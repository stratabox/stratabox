//! Cluster crash resilience, private mount namespace isolation under `SIGKILL`, synchronous
//! `Drop` cleanup, and startup mount/loop self-healing tests.

mod common;

use common::http_client;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use stratabox_daemon::fs_atomic::default_writable_work_base_dir;
use stratabox_daemon::{
    build_erofs_layer, cleanup_process_bootstrap_cache, ClusterConfig, ClusterReadyManifest,
    RunningCluster,
};
use stratabox_proto::models::{
    BackendKind, CreateSandboxRequest, ExecRequest, ExecResponse, PauseResponse, SandboxInfo,
    SandboxState,
};
use stratabox_storage::fs_util::safe_layer_slug;
use stratabox_storage::{
    attach_loop_device, init_private_mounts_root, LinuxStorageProvider, StorageConfig,
};
use uuid::Uuid;

fn find_cgroups_owned_by_daemon_pid(daemon_pid: u32, sandbox_ids: &[&str]) -> BTreeSet<PathBuf> {
    let mut owned = BTreeSet::new();
    if let Ok(rd) = fs::read_dir("/proc") {
        for ent in rd.flatten() {
            let Ok(sub_pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(stat) = fs::read_to_string(ent.path().join("stat")) else {
                continue;
            };
            let Some(rparen) = stat.rfind(')') else {
                continue;
            };
            let ppid = stat[rparen + 1..]
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u32>().ok());
            if ppid != Some(daemon_pid) && sub_pid != daemon_pid {
                continue;
            }
            if let Ok(cg_text) = fs::read_to_string(ent.path().join("cgroup")) {
                for line in cg_text.lines() {
                    if let Some(rel) = line.strip_prefix("0::/") {
                        if let Some(top) = rel.split('/').next() {
                            if top.starts_with("stratabox-") {
                                owned.insert(PathBuf::from("/sys/fs/cgroup").join(top));
                            }
                        }
                    }
                }
            }
        }
    }
    if let Ok(rd) = fs::read_dir("/sys/fs/cgroup") {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("stratabox-"))
            {
                for sid in sandbox_ids {
                    if p.join(sid).exists() {
                        owned.insert(p.clone());
                    }
                }
            }
        }
    }
    owned
}

fn cleanup_cgroups(cgroups: &BTreeSet<PathBuf>) {
    for cg in cgroups {
        if let Ok(rd) = fs::read_dir(cg) {
            for leaf in rd.flatten() {
                let p = leaf.path();
                if p.is_dir() {
                    let _ = fs::write(p.join("cgroup.freeze"), "0");
                    let _ = fs::write(p.join("cgroup.kill"), "1");
                    for _ in 0..20 {
                        if fs::remove_dir(&p).is_ok() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            }
        }
        let _ = fs::remove_dir(cg);
    }
}

fn host_has_loop_under(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir("/sys/block") else {
        return false;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        if !name.to_string_lossy().starts_with("loop") {
            continue;
        }
        if let Ok(backing) = fs::read_to_string(ent.path().join("loop/backing_file")) {
            let cleaned = backing
                .trim_end_matches('\n')
                .strip_suffix(" (deleted)")
                .unwrap_or_else(|| backing.trim_end_matches('\n'));
            if Path::new(cleaned).starts_with(dir) {
                return true;
            }
        }
    }
    false
}

fn cleanup_daemon_taps_and_nft(daemon_pid: u32) {
    let prefix = format!("dt{}_", daemon_pid % 1000);
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return;
    };
    for ent in entries.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) {
            continue;
        }
        let _ = Command::new("ip")
            .args(["link", "del", &name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let table = format!("stratabox_vm_{name}");
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", &table])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[tokio::test]
async fn sigkill_cluster_daemon_leaves_zero_host_mounts_cache_files_or_ebusy() {
    if !common::host_kernel_isolation_available() {
        eprintln!("skipping sigkill_cluster_daemon test: host cgroup/mountns unavailable");
        return;
    }
    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_stratabox-daemon"));
    assert!(
        daemon_bin.is_file(),
        "compiled stratabox-daemon binary missing at {}",
        daemon_bin.display()
    );

    // Keep `test_root` short so `<test_root>/j/firecracker/<uid>-g0/root/vsock.sock` stays under
    // Linux's 108-byte `sun_path` limit and `remove_dir_all(&test_root)` verifies zero `EBUSY`
    // on jailed Firecracker bind mounts after `SIGKILL`.
    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let test_root = default_writable_work_base_dir().join(format!("sbx-sk-{short_id}"));
    let work_dir = test_root.join("wd");
    let jail_chroot_base = test_root.join("j");
    let ready_file = test_root.join("ready.json");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&jail_chroot_base).unwrap();

    let dead_pid = 999_991u32;
    let stale_stratabox_cache = default_writable_work_base_dir()
        .join(format!("stratabox-bootstrap-base-cache-{dead_pid}.erofs"));
    if !Path::new(&format!("/proc/{dead_pid}")).exists() {
        fs::write(&stale_stratabox_cache, b"stale_cache").unwrap();
    }

    let mut child = Command::new(&daemon_bin)
        .args([
            "cluster",
            "--listen",
            "127.0.0.1:0",
            "--edges",
            "2",
            "--work-dir",
            &work_dir.to_string_lossy(),
            "--firecracker-chroot-base",
            &jail_chroot_base.to_string_lossy(),
            "--ready-file",
            &ready_file.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn stratabox-daemon cluster child process");
    let child_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(45);
    while !ready_file.is_file() {
        if let Some(status) = child.try_wait().unwrap() {
            let owned_cgs = find_cgroups_owned_by_daemon_pid(child_pid, &[]);
            let err_out = child
                .wait_with_output()
                .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
                .unwrap_or_default();
            cleanup_cgroups(&owned_cgs);
            let _ = fs::remove_file(&stale_stratabox_cache);
            let _ = fs::remove_dir_all(&test_root);
            panic!("stratabox-daemon cluster exited early ({status}): {err_out}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for stratabox-daemon ready-file {}",
            ready_file.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let manifest: ClusterReadyManifest =
        serde_json::from_slice(&fs::read(&ready_file).unwrap()).expect("parse ready.json");
    let base_url = manifest.endpoint.clone();
    let client = http_client(&manifest.root_token);

    if !Path::new(&format!("/proc/{dead_pid}")).exists() {
        assert!(
            !stale_stratabox_cache.exists(),
            "stale dead-PID bootstrap cache {} should have been purged on startup",
            stale_stratabox_cache.display()
        );
    }

    let mdev_src = test_root.join("mdev_layer_src");
    fs::create_dir_all(mdev_src.join("workspace/data")).unwrap();
    fs::write(
        mdev_src.join("workspace/data/payload.bin"),
        vec![0x42u8; 512 * 1024],
    )
    .unwrap();
    let layer_id = "ws/multidev-sigkill:v1";
    let slug = safe_layer_slug(layer_id);
    let meta_erofs = manifest.shared_3fs_dir.join(format!("{slug}.meta.erofs"));
    let data_blob = manifest.shared_3fs_dir.join(format!("{slug}.data.blob"));
    build_erofs_layer(&mdev_src, &meta_erofs, Some(&data_blob), 262_144)
        .expect("build multi-device EROFS layer");
    fs::write(
        manifest.shared_3fs_dir.join(format!("{slug}.meta.json")),
        serde_json::to_vec_pretty(&serde_json::json!({
            "layer_id": layer_id,
            "kind": "workspace",
            "erofs_file": format!("{slug}.meta.erofs"),
            "blob_file": format!("{slug}.data.blob"),
        }))
        .unwrap(),
    )
    .unwrap();
    let _ = fs::remove_dir_all(&mdev_src);

    let ctr: SandboxInfo = client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            base_layer: Some("base:default".into()),
            workspace_layers: vec![layer_id.into()],
            memory_limit_mb: 512,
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
    let ctr_id = ctr.sandbox_id.to_string();

    let ctr_exec: ExecResponse = client
        .post(format!("{base_url}/v1/sandboxes/{ctr_id}/exec"))
        .json(&ExecRequest {
            cmd: "stat -c %s /workspace/data/payload.bin && head -c 16 /workspace/data/payload.bin | wc -c".into(),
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
    assert_eq!(ctr_exec.exit_code, 0, "stderr: {}", ctr_exec.stderr);
    assert!(ctr_exec.stdout.contains("524288"));

    let _bg_exec: ExecResponse = client
        .post(format!("{base_url}/v1/sandboxes/{ctr_id}/exec"))
        .json(&ExecRequest {
            cmd: "python3 -c 'import time\nx = bytearray(b\"Z\" * (16 * 1024 * 1024))\nopen(\"/tmp/mem16\", \"w\").write(str(len(x)))\ntime.sleep(60)'".into(),
            background: true,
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

    for _ in 0..40 {
        let chk: ExecResponse = client
            .post(format!("{base_url}/v1/sandboxes/{ctr_id}/exec"))
            .json(&ExecRequest {
                cmd: "cat /tmp/mem16 2>/dev/null || true".into(),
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
        if chk.stdout.trim() == "16777216" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let paused_ctr: PauseResponse = client
        .post(format!("{base_url}/v1/sandboxes/{ctr_id}/pause"))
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
    assert_eq!(paused_ctr.state, SandboxState::Paused);
    assert_eq!(
        paused_ctr.reclaimed_bytes,
        paused_ctr.cgroup_reclaimed_bytes
    );
    assert!(
        paused_ctr.reclaimed_bytes > 0 && paused_ctr.reclaimed_bytes < 64 * 1024 * 1024,
        "expected container reclaimed_bytes in (0, 64 MiB), got {}",
        paused_ctr.reclaimed_bytes
    );
    assert!(
        paused_ctr.advised_vma_bytes > paused_ctr.cgroup_reclaimed_bytes,
        "expected advised_vma_bytes ({}) > cgroup_reclaimed_bytes ({})",
        paused_ctr.advised_vma_bytes,
        paused_ctr.cgroup_reclaimed_bytes
    );

    let resumed_ctr: ExecResponse = client
        .post(format!("{base_url}/v1/sandboxes/{ctr_id}/exec"))
        .json(&ExecRequest {
            cmd: "cat /tmp/mem16".into(),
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
    assert_eq!(resumed_ctr.stdout.trim(), "16777216");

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

    let owned_cgroups = find_cgroups_owned_by_daemon_pid(child_pid, &[&ctr_id, &uvm_id]);

    let host_mounts_during = fs::read_to_string("/proc/mounts").unwrap_or_default();
    assert!(
        !host_mounts_during.contains(&work_dir.to_string_lossy().to_string()),
        "mounts inside stratabox-daemon private mountns must never propagate to host /proc/mounts: {}",
        work_dir.display()
    );

    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child_pid as i32),
        nix::sys::signal::Signal::SIGKILL,
    )
    .expect("send SIGKILL to stratabox-daemon");
    let _exit_status = child.wait().expect("wait for SIGKILLed stratabox-daemon");

    // Wait up to 500ms for `PR_SET_PDEATHSIG` child VMs/containers to exit and autoclear loop FDs.
    for _ in 0..50 {
        if !host_has_loop_under(&work_dir) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let host_mounts_after = fs::read_to_string("/proc/mounts").unwrap_or_default();
    assert!(
        !host_mounts_after.contains(&work_dir.to_string_lossy().to_string()),
        "orphan mount leaked in host /proc/mounts after SIGKILL for {}",
        work_dir.display()
    );
    assert!(
        !host_has_loop_under(&work_dir),
        "orphan /dev/loop* device leaked after SIGKILL for {}",
        work_dir.display()
    );

    let leaked_cache = PathBuf::from(format!(
        "/var/tmp/stratabox-bootstrap-base-cache-{child_pid}.erofs"
    ));
    assert!(
        !leaked_cache.exists(),
        "orphan bootstrap cache file leaked after SIGKILL: {}",
        leaked_cache.display()
    );

    fs::remove_dir_all(&work_dir).unwrap_or_else(|e| {
        panic!(
            "fs::remove_dir_all({}) failed after SIGKILL (must never hit EBUSY): {e}",
            work_dir.display()
        )
    });
    fs::remove_dir_all(&test_root).unwrap_or_else(|e| {
        panic!(
            "fs::remove_dir_all({}) (incl. jailed chroot base) failed after SIGKILL: {e}",
            test_root.display()
        )
    });

    cleanup_cgroups(&owned_cgroups);
    cleanup_daemon_taps_and_nft(child_pid);
}

#[tokio::test]
async fn sync_drop_without_async_shutdown_and_startup_self_healing_gc() {
    if !common::host_kernel_isolation_available() {
        eprintln!("skipping sync_drop_without_async_shutdown test: host cgroup/mountns unavailable");
        return;
    }
    let cfg = ClusterConfig::multi_edge_ephemeral(1, false);
    let drop_wd = cfg.work_dir.clone();
    {
        let cluster = RunningCluster::start(cfg)
            .await
            .expect("start cluster for sync Drop");
        let client = http_client(cluster.root_token());
        let ctr: SandboxInfo = client
            .post(format!("{}/v1/sandboxes", cluster.endpoint()))
            .json(&CreateSandboxRequest {
                backend: BackendKind::Container,
                base_layer: Some("base:default".into()),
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
        let exec_res: ExecResponse = client
            .post(format!(
                "{}/v1/sandboxes/{}/exec",
                cluster.endpoint(),
                ctr.sandbox_id
            ))
            .json(&ExecRequest {
                cmd: "echo SYNC_DROP_ALIVE".into(),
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
        assert_eq!(exec_res.stdout.trim(), "SYNC_DROP_ALIVE");
    }

    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    assert!(
        !mounts.contains(&drop_wd.to_string_lossy().to_string()),
        "sync Drop leaked mounts under {}",
        drop_wd.display()
    );
    assert!(
        !drop_wd.exists(),
        "sync Drop failed to remove work_dir {} cleanly",
        drop_wd.display()
    );

    let gc_root = default_writable_work_base_dir()
        .join(format!("stratabox-selfheal-gc-{}", Uuid::new_v4().simple()));
    let stale_mnt = gc_root.join("mounts/stale_sub");
    fs::create_dir_all(&stale_mnt).unwrap();
    init_private_mounts_root(&stale_mnt).unwrap();

    let stale_img = gc_root.join("stale_loop.raw");
    fs::write(&stale_img, vec![0u8; 64 * 1024]).unwrap();
    let leaked_loop = attach_loop_device(&stale_img, true).unwrap();
    assert!(host_has_loop_under(&gc_root));

    let healed = LinuxStorageProvider::with_config(StorageConfig::new(&gc_root), None)
        .expect("LinuxStorageProvider startup self-healing GC");
    assert!(
        !host_has_loop_under(&gc_root),
        "startup GC should have detached leaked loop {}",
        leaked_loop.display()
    );
    let mounts_mid = fs::read_to_string("/proc/mounts").unwrap_or_default();
    assert!(
        !mounts_mid.contains(&stale_mnt.to_string_lossy().to_string()),
        "startup GC should have unmounted stale submount {}",
        stale_mnt.display()
    );
    drop(healed);
    fs::remove_dir_all(&gc_root).unwrap();
    cleanup_process_bootstrap_cache();
}
