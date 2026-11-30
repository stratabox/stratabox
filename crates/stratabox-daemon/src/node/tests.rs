use super::*;
use std::io;
use std::os::unix::net::UnixListener;

#[test]
fn persistent_work_dir_self_healing_cleans_crash_residue_and_preserves_protected_data() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let work_dir = tmp.path().join("edge-work");

    let images_file = work_dir.join("storage/images/base.erofs");
    let l2_file = work_dir.join("storage/local_block_l2/chunk-00.bin");
    let snap_file = work_dir.join("snapshots/snap-01/memory.bin");
    let layers_file = work_dir.join("layers/oci-manifest.json");
    let base_erofs = work_dir.join("base-default.erofs");
    for file in [
        &images_file,
        &l2_file,
        &snap_file,
        &layers_file,
        &base_erofs,
    ] {
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, b"persisted-data").unwrap();
    }

    let stale_sbx_storage = work_dir.join("storage/mounts/sandboxes/sbx-crashed-01");
    fs::create_dir_all(stale_sbx_storage.join("upper")).unwrap();
    fs::create_dir_all(stale_sbx_storage.join("work")).unwrap();
    fs::write(stale_sbx_storage.join("upper/dirty.txt"), b"stale").unwrap();

    let stale_sbx_direct = work_dir.join("sandboxes/sbx-crashed-direct");
    fs::create_dir_all(stale_sbx_direct.join("merged")).unwrap();

    let stale_staging = work_dir.join("storage/staging/pack-tmp-99");
    fs::create_dir_all(&stale_staging).unwrap();
    fs::write(stale_staging.join("partial.bin"), b"partial").unwrap();

    let stale_rt_dir = work_dir.join("runtime/stratabox-edge-01-ctr-dead0001");
    fs::create_dir_all(&stale_rt_dir).unwrap();
    let dead_sock_path = stale_rt_dir.join("aether.sock");
    {
        let _dead_listener = UnixListener::bind(&dead_sock_path).unwrap();
    }
    assert!(dead_sock_path.exists());
    fs::write(stale_rt_dir.join("aether.log"), b"stale log").unwrap();

    let loose_dead_sock = work_dir.join("runtime/orphan-aether.sock");
    {
        let _dead_listener = UnixListener::bind(&loose_dead_sock).unwrap();
    }

    let mounted_sbx = work_dir.join("storage/mounts/sandboxes/sbx-still-mounted");
    fs::create_dir_all(mounted_sbx.join("merged")).unwrap();

    let live_rt_dir = work_dir.join("runtime/stratabox-edge-01-ctr-live0002");
    fs::create_dir_all(&live_rt_dir).unwrap();
    let live_sock_path = live_rt_dir.join("aether.sock");
    let _live_listener = UnixListener::bind(&live_sock_path).unwrap();

    let external_dir = tmp.path().join("other-node-dir");
    fs::create_dir_all(&external_dir).unwrap();
    let external_file = external_dir.join("important.txt");
    fs::write(&external_file, b"do-not-delete").unwrap();
    let rogue_symlink = work_dir.join("runtime/cross-node-link");
    std::os::unix::fs::symlink(&external_dir, &rogue_symlink).unwrap();

    let mounted_clone = mounted_sbx.clone();
    let report = heal_persistent_work_dir_with_checker("edge-01", &work_dir, false, move |p| {
        Ok(p == mounted_clone)
    });

    assert_eq!(report.removed_sandbox_dirs, 2);
    assert_eq!(report.removed_runtime_entries, 2);
    assert_eq!(report.removed_dead_sockets, 2);
    assert_eq!(report.removed_staging_entries, 1);
    assert_eq!(report.skipped_mounted, 1);
    assert_eq!(report.skipped_active, 2);
    assert!(!report.skipped_locked);
    assert_eq!(report.errors, 0);

    assert!(!stale_sbx_storage.exists());
    assert!(!stale_sbx_direct.exists());
    assert!(!stale_staging.exists());
    assert!(!stale_rt_dir.exists());
    assert!(!loose_dead_sock.exists());

    assert!(images_file.is_file());
    assert!(l2_file.is_file());
    assert!(snap_file.is_file());
    assert!(layers_file.is_file());
    assert!(base_erofs.is_file());
    assert!(mounted_sbx.is_dir());
    assert!(live_rt_dir.is_dir());
    assert!(live_sock_path.exists());
    assert!(external_file.is_file());
}

#[test]
fn persistent_work_dir_healing_respects_exclusive_owner_lock_and_fails_closed_on_mount_err() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let work_dir = tmp.path().join("locked-work");
    let stale_dir = work_dir.join("runtime/stale-sbx");
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(stale_dir.join("aether.log"), b"log").unwrap();

    let holder = WorkDirOwnerLock::try_acquire(&work_dir, "edge-live")
        .unwrap()
        .expect("initial lock acquisition must succeed");
    let (second_lock, locked_report) = heal_persistent_work_dir("edge-second", &work_dir);
    assert!(second_lock.is_none());
    assert!(locked_report.skipped_locked);
    assert_eq!(locked_report.total_removed(), 0);
    assert!(stale_dir.exists(), "locked work_dir must never be swept");

    let err_report = heal_persistent_work_dir_with_checker("edge-01", &work_dir, false, |_| {
        Err(io::Error::other(
            "simulated /proc/self/mountinfo read failure",
        ))
    });
    assert_eq!(err_report.removed_runtime_entries, 0);
    assert_eq!(err_report.errors, 1);
    assert!(stale_dir.exists());

    drop(holder);
    let (reacquired_lock, healed_report) = heal_persistent_work_dir("edge-restarted", &work_dir);
    assert!(reacquired_lock.is_some());
    assert!(!healed_report.skipped_locked);
    assert_eq!(healed_report.removed_runtime_entries, 1);
    assert!(!stale_dir.exists());
}

#[test]
fn host_disk_stat_fn_reports_real_volume_capacity_and_ancestor_fallback() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let stat_fn = host_disk_stat_fn();

    let (avail_mb, total_mb, inode_pct) =
        stat_fn(tmp.path()).expect("statvfs on existing tempdir must succeed");
    assert!(total_mb > 0, "expected total_mb > 0, got {total_mb}");
    assert!(
        avail_mb <= total_mb,
        "avail_mb ({avail_mb}) must be <= total_mb ({total_mb})"
    );
    assert!(
        (0.0..=100.0).contains(&inode_pct),
        "inode_free_pct must be in [0, 100], got {inode_pct}"
    );

    let nested_missing = tmp.path().join("not/yet/created/runtime");
    let (nested_avail, nested_total, nested_inode) =
        stat_fn(&nested_missing).expect("ancestor fallback must succeed");
    assert_eq!(nested_total, total_mb);
    assert!(nested_avail <= nested_total);
    assert!((0.0..=100.0).contains(&nested_inode));
}
