//! Reusable `SnapshotTemplateStore` CRUD, path-traversal validation, CoW disk cloning,
//! and direct Firecracker v1.18.0 `/snapshot/load` UFFD `DiffChain` integration tests.

mod common;

use common::{create_sparse_file, fill_pattern_page, PAGE_SIZE};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use stratabox_proto::error::ErrorCode;
use stratabox_proto::models::BackendKind;
use stratabox_sandbox::uffd::{
    clone_disk_cow, measure_sparse_mem_file, SnapshotTemplateManifest, SnapshotTemplateStore,
    UffdBacking, UffdServer, SNAPSHOT_KIND_DIFF, SNAPSHOT_KIND_FULL,
};
use tempfile::TempDir;

#[test]
fn test_snapshot_template_store_crud_path_traversal_and_cow_disk_isolation() {
    let tmp = TempDir::new().unwrap();
    let store = SnapshotTemplateStore::new(tmp.path().join("templates")).unwrap();

    // Reject path traversal and malformed IDs on store entry points.
    for bad in [
        "../escape",
        "../../etc/passwd",
        "/abs/path",
        "nested/id",
        "..",
        ".",
        ".hidden",
        "",
        "bad..id",
        "has space",
    ] {
        let err = store.get_manifest(bad).unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::InvalidArgument,
            "expected InvalidArgument for '{bad}', got {err:?}"
        );
        assert_eq!(
            store.delete_template(bad).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    let base_dir = store.prepare_template_dir("snap-base-1").unwrap();
    let base_mem = base_dir.join("vm.mem");
    let base_state = base_dir.join("vm.snap");
    let rw_tpl = base_dir.join("rwdisk.ext4");
    fs::write(&base_state, b"firecracker-state-v1").unwrap();
    create_sparse_file(&base_mem, 8, &[(0, fill_pattern_page(0x33, 33))]);
    create_sparse_file(
        &rw_tpl,
        64,
        &[
            (0, fill_pattern_page(0x44, 44)),
            (63, fill_pattern_page(0x88, 88)),
        ],
    );

    let mut labels = BTreeMap::new();
    labels.insert("env".to_string(), "python-3.12".to_string());

    let base_manifest = SnapshotTemplateManifest {
        snapshot_id: "snap-base-1".to_string(),
        source_sandbox_id: "stratabox-edge01-uvm-abc123".to_string(),
        project_id: None,
        backend: BackendKind::MicroVm,
        snapshot_kind: SNAPSHOT_KIND_FULL.to_string(),
        parent_snapshot_id: None,
        snap_state_file: base_state,
        base_mem_file: base_mem.clone(),
        diff_mem_files: Vec::new(),
        memory_limit_mb: 256,
        vcpus: 2,
        mem_size_bytes: 256 * 1024 * 1024,
        dirty_bytes: 0,
        pmem_layer_files: vec![PathBuf::from("/var/lib/stratabox/layers/base.erofs")],
        pmem_layer_blobs: Vec::new(),
        staged_pmem_backings: Vec::new(),
        staged_ro_drive_backings: Vec::new(),
        rw_disk_template: Some(rw_tpl.clone()),
        docker_disk_template: None,
        has_tap: true,
        guest_mac: Some("02:aa:bb:cc:dd:ee".to_string()),
        guest_ip: Some("10.200.0.2".to_string()),
        host_ip: Some("10.200.0.1".to_string()),
        vsock_port: 5500,
        created_at_ms: 1_700_000_001_000,
        labels,
    };
    store.save_manifest(&base_manifest).unwrap();

    // Create child diff template referencing base_manifest.
    let diff_dir = store.prepare_template_dir("snap-diff-2").unwrap();
    let diff_mem = diff_dir.join("diff.mem");
    let diff_state = diff_dir.join("vm.snap");
    fs::write(&diff_state, b"firecracker-state-v2").unwrap();
    create_sparse_file(&diff_mem, 8, &[(1, fill_pattern_page(0x77, 77))]);

    let diff_manifest = SnapshotTemplateManifest {
        snapshot_id: "snap-diff-2".to_string(),
        source_sandbox_id: "stratabox-edge01-uvm-abc123".to_string(),
        project_id: None,
        backend: BackendKind::MicroVm,
        snapshot_kind: SNAPSHOT_KIND_DIFF.to_string(),
        parent_snapshot_id: Some("snap-base-1".to_string()),
        snap_state_file: diff_state,
        base_mem_file: base_mem,
        diff_mem_files: vec![diff_mem],
        memory_limit_mb: 256,
        vcpus: 2,
        mem_size_bytes: 256 * 1024 * 1024,
        dirty_bytes: PAGE_SIZE as u64,
        pmem_layer_files: vec![PathBuf::from("/var/lib/stratabox/layers/base.erofs")],
        pmem_layer_blobs: Vec::new(),
        staged_pmem_backings: Vec::new(),
        staged_ro_drive_backings: Vec::new(),
        rw_disk_template: Some(rw_tpl.clone()),
        docker_disk_template: None,
        has_tap: true,
        guest_mac: Some("02:aa:bb:cc:dd:ee".to_string()),
        guest_ip: Some("10.200.0.2".to_string()),
        host_ip: Some("10.200.0.1".to_string()),
        vsock_port: 5500,
        created_at_ms: 1_700_000_002_000,
        labels: BTreeMap::new(),
    };
    store.save_manifest(&diff_manifest).unwrap();

    assert_eq!(store.get_manifest("snap-base-1").unwrap(), base_manifest);
    assert_eq!(store.get_manifest("snap-diff-2").unwrap(), diff_manifest);
    let listed = store.list_manifests().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].snapshot_id, "snap-base-1");
    assert_eq!(listed[1].snapshot_id, "snap-diff-2");

    // Mark rw_tpl read-only (0o444) and verify `clone_disk_cow` produces an owner-writable sparse copy.
    fs::set_permissions(&rw_tpl, fs::Permissions::from_mode(0o444)).unwrap();
    let clone_a = tmp.path().join("sandbox-a/rwdisk.ext4");
    let clone_b = tmp.path().join("sandbox-b/rwdisk.ext4");
    clone_disk_cow(&rw_tpl, &clone_a).expect("clone_disk_cow A");
    clone_disk_cow(&rw_tpl, &clone_b).expect("clone_disk_cow B");
    assert_ne!(
        fs::metadata(&clone_a).unwrap().mode() & 0o200,
        0,
        "cloned disk must have owner-write bit even when source template is 0o444"
    );

    // Mutate clone_a and confirm rw_tpl and clone_b remain untouched.
    {
        let fa = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&clone_a)
            .unwrap();
        fa.write_all_at(&vec![0xFFu8; PAGE_SIZE], 0).unwrap();
        fa.write_all_at(&vec![0xABu8; PAGE_SIZE], (10 * PAGE_SIZE) as u64)
            .unwrap();
    }
    let mut tpl_p0 = vec![0u8; PAGE_SIZE];
    let mut b_p0 = vec![0u8; PAGE_SIZE];
    let mut b_p10 = vec![0u8; PAGE_SIZE];
    File::open(&rw_tpl)
        .unwrap()
        .read_exact_at(&mut tpl_p0, 0)
        .unwrap();
    File::open(&clone_b)
        .unwrap()
        .read_exact_at(&mut b_p0, 0)
        .unwrap();
    File::open(&clone_b)
        .unwrap()
        .read_exact_at(&mut b_p10, (10 * PAGE_SIZE) as u64)
        .unwrap();
    assert_eq!(tpl_p0, fill_pattern_page(0x44, 44));
    assert_eq!(b_p0, fill_pattern_page(0x44, 44));
    assert_eq!(b_p10, vec![0u8; PAGE_SIZE]);
    assert!(
        fs::metadata(&clone_b).unwrap().blocks() * 512 < (64 * PAGE_SIZE) as u64,
        "cloned sparse disk should remain sparse"
    );

    // Verify a standalone template sharing `rw_disk_template` blocks deleting `snap-base-1`.
    let sibling_dir = store.prepare_template_dir("snap-shared-disk").unwrap();
    let sibling_mem = sibling_dir.join("vm.mem");
    let sibling_state = sibling_dir.join("vm.snap");
    fs::write(&sibling_state, b"firecracker-state-sib").unwrap();
    create_sparse_file(&sibling_mem, 8, &[(0, fill_pattern_page(0x55, 55))]);
    let sibling_manifest = SnapshotTemplateManifest {
        snapshot_id: "snap-shared-disk".to_string(),
        source_sandbox_id: "stratabox-edge01-uvm-sib".to_string(),
        project_id: None,
        backend: BackendKind::MicroVm,
        snapshot_kind: SNAPSHOT_KIND_FULL.to_string(),
        parent_snapshot_id: None,
        snap_state_file: sibling_state,
        base_mem_file: sibling_mem,
        diff_mem_files: Vec::new(),
        memory_limit_mb: 256,
        vcpus: 2,
        mem_size_bytes: 256 * 1024 * 1024,
        dirty_bytes: 0,
        pmem_layer_files: Vec::new(),
        pmem_layer_blobs: Vec::new(),
        staged_pmem_backings: Vec::new(),
        staged_ro_drive_backings: Vec::new(),
        rw_disk_template: Some(rw_tpl.clone()),
        docker_disk_template: None,
        has_tap: false,
        guest_mac: None,
        guest_ip: None,
        host_ip: None,
        vsock_port: 5500,
        created_at_ms: 1_700_000_003_000,
        labels: BTreeMap::new(),
    };
    store.save_manifest(&sibling_manifest).unwrap();

    let del_parent_err = store.delete_template("snap-base-1").unwrap_err();
    assert_eq!(del_parent_err.code, ErrorCode::InvalidArgument);

    store.delete_template("snap-diff-2").unwrap();
    let del_shared_err = store.delete_template("snap-base-1").unwrap_err();
    assert_eq!(del_shared_err.code, ErrorCode::InvalidArgument);

    store.delete_template("snap-shared-disk").unwrap();
    store.delete_template("snap-base-1").unwrap();
    assert!(store.list_manifests().unwrap().is_empty());
    assert_eq!(
        store.get_manifest("snap-base-1").unwrap_err().code,
        ErrorCode::NotFound
    );
}

fn fc_http_sync(sock_path: &Path, method: &str, uri: &str, body: &Value) -> (u16, String) {
    let payload = serde_json::to_vec(body).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match UnixStream::connect(sock_path) {
            Ok(s) => break s,
            Err(e)
                if Instant::now() < deadline
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                    ) =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!(
                "connect Firecracker api.sock ({}): {e}",
                sock_path.display()
            ),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let req = format!(
        "{method} {uri} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&payload).unwrap();
    stream.flush().unwrap();

    let mut hdr = Vec::new();
    let mut b = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut b).unwrap();
        assert!(n > 0, "EOF reading Firecracker HTTP headers");
        hdr.push(b[0]);
    }
    let hdr_str = String::from_utf8_lossy(&hdr);
    let mut lines = hdr_str.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    if status == 204 {
        return (status, String::new());
    }
    let mut cl = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut resp = vec![0u8; cl];
    if cl > 0 {
        stream.read_exact(&mut resp).unwrap();
    }
    (status, String::from_utf8_lossy(&resp).into_owned())
}

fn wait_for_file(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

fn find_firecracker_vmlinux() -> Option<PathBuf> {
    if let Ok(env_k) = std::env::var("STRATABOX_FIRECRACKER_KERNEL") {
        let p = PathBuf::from(env_k);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(ws_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
    {
        let ws_k = ws_root.join("var/firecracker/vmlinux");
        if ws_k.is_file() {
            return Some(ws_k);
        }
    }
    for cand in [
        "var/firecracker/vmlinux",
        "/var/lib/stratabox/firecracker/vmlinux",
    ] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[test]
fn test_real_firecracker_v118_uffd_diff_snapshot_restore() {
    let fc_bin = Path::new("/usr/local/bin/firecracker");
    let Some(kernel) = find_firecracker_vmlinux() else {
        eprintln!("skipping Firecracker UFFD test: vmlinux not found");
        return;
    };
    if !fc_bin.is_file() || !Path::new("/dev/kvm").exists() {
        eprintln!("skipping Firecracker UFFD test: /usr/local/bin/firecracker or /dev/kvm missing");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let api1 = tmp.path().join("api1.sock");
    let api2 = tmp.path().join("api2.sock");
    let uffd_sock = tmp.path().join("uffd.sock");
    let cfg_path = tmp.path().join("fc-cfg.json");
    let full_snap = tmp.path().join("full.snap");
    let full_mem = tmp.path().join("full.mem");
    let diff_snap = tmp.path().join("diff.snap");
    let diff_mem = tmp.path().join("diff.mem");

    let cfg = json!({
        "boot-source": {
            "kernel_image_path": kernel,
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off nokaslr kho=off"
        },
        "drives": [],
        "machine-config": {
            "vcpu_count": 1,
            "mem_size_mib": 128,
            "smt": false,
            "track_dirty_pages": true
        }
    });
    fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();

    // Boot Firecracker #1, capture a Full snapshot, resume briefly to dirty pages, then capture Diff.
    let mut fc1 = Command::new(fc_bin)
        .args([
            "--api-sock",
            &api1.to_string_lossy(),
            "--config-file",
            &cfg_path.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn firecracker #1");

    assert!(
        wait_for_file(&api1, Duration::from_secs(5)),
        "api1.sock did not appear"
    );
    thread::sleep(Duration::from_millis(80));

    let (st, body) = fc_http_sync(&api1, "PATCH", "/vm", &json!({ "state": "Paused" }));
    assert_eq!(st, 204, "PATCH /vm Paused failed: {body}");

    let (st, body) = fc_http_sync(
        &api1,
        "PUT",
        "/snapshot/create",
        &json!({
            "snapshot_type": "Full",
            "snapshot_path": full_snap,
            "mem_file_path": full_mem,
            "sync_snapshot_files": false
        }),
    );
    assert_eq!(st, 204, "PUT /snapshot/create Full failed: {body}");

    let (st, body) = fc_http_sync(&api1, "PATCH", "/vm", &json!({ "state": "Resumed" }));
    assert_eq!(st, 204, "PATCH /vm Resumed failed: {body}");
    thread::sleep(Duration::from_millis(60));
    let (st, body) = fc_http_sync(&api1, "PATCH", "/vm", &json!({ "state": "Paused" }));
    assert_eq!(st, 204, "PATCH /vm Paused #2 failed: {body}");

    let (st, body) = fc_http_sync(
        &api1,
        "PUT",
        "/snapshot/create",
        &json!({
            "snapshot_type": "Diff",
            "snapshot_path": diff_snap,
            "mem_file_path": diff_mem,
            "sync_snapshot_files": false
        }),
    );
    assert_eq!(st, 204, "PUT /snapshot/create Diff failed: {body}");

    let _ = fc1.kill();
    let _ = fc1.wait();

    let full_stats = measure_sparse_mem_file(&full_mem).unwrap();
    let diff_stats = measure_sparse_mem_file(&diff_mem).unwrap();
    assert_eq!(full_stats.logical_bytes, 128 * 1024 * 1024);
    assert_eq!(diff_stats.logical_bytes, 128 * 1024 * 1024);
    assert!(
        diff_stats.allocated_blocks_bytes < full_stats.allocated_blocks_bytes,
        "expected sparse Diff ({diff_stats:?}) to be smaller than Full ({full_stats:?})"
    );

    // Serve `[full_mem, diff_mem]` lazily via `UffdServer` without merging on disk.
    let mut uffd_srv = UffdServer::start(
        &uffd_sock,
        UffdBacking::DiffChain {
            base_mem: full_mem.clone(),
            diff_mems: vec![diff_mem.clone()],
        },
        None,
    )
    .expect("start UffdServer for Firecracker v1.18.0");

    // Boot Firecracker #2 and load `diff_snap` with `mem_backend: Uffd` and `resume_vm: true`.
    let mut fc2 = Command::new(fc_bin)
        .args(["--api-sock", &api2.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn firecracker #2");

    assert!(
        wait_for_file(&api2, Duration::from_secs(5)),
        "api2.sock did not appear"
    );

    let (st, body) = fc_http_sync(
        &api2,
        "PUT",
        "/snapshot/load",
        &json!({
            "snapshot_path": diff_snap,
            "mem_backend": {
                "backend_type": "Uffd",
                "backend_path": uffd_sock
            },
            "track_dirty_pages": true,
            "clock_realtime": true,
            "resume_vm": true
        }),
    );
    assert_eq!(
        st, 204,
        "Firecracker v1.18.0 PUT /snapshot/load (Uffd) failed: {body}"
    );

    thread::sleep(Duration::from_millis(120));

    let (st, body) = fc_http_sync(&api2, "PATCH", "/vm", &json!({ "state": "Paused" }));
    assert_eq!(
        st, 204,
        "PATCH /vm Paused on UFFD-restored VM failed: {body}"
    );

    let metrics = uffd_srv.metrics_snapshot();
    assert!(
        metrics.connected,
        "UffdServer never received Firecracker handshake"
    );
    assert_eq!(
        metrics.errors, 0,
        "unexpected UFFD server errors: {metrics:?}"
    );
    assert!(
        metrics.faults_served > 0,
        "expected KVM/Firecracker page faults to be served: {metrics:?}"
    );
    assert!(
        metrics.bytes_copied > 0,
        "expected non-zero guest memory bytes copied: {metrics:?}"
    );
    assert!(
        metrics.bytes_copied < 128 * 1024 * 1024,
        "expected lazy demand paging (< 128 MiB copied), got {} bytes",
        metrics.bytes_copied
    );

    let _ = fc2.kill();
    let _ = fc2.wait();
    uffd_srv.shutdown();
    assert!(!uffd_srv.is_running());
    assert!(!uffd_sock.exists());
}
