use super::*;

#[test]
fn fncall_pool_orphan_gc_and_readonly_liveness_probes() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path().join("tmp_root");
    let cg_root = tmp.path().join("cgroup_root");
    let lock_dir = tmp.path().join("cgroup_locks");
    fs::create_dir_all(&base).unwrap();
    fs::create_dir_all(&cg_root).unwrap();
    fs::create_dir_all(&lock_dir).unwrap();

    let live_pool = base.join(format!("{FNCALL_POOL_DIR_PREFIX}live1111"));
    fs::create_dir_all(&live_pool).unwrap();
    let live_lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(live_pool.join(FALLBACK_OWNER_LOCK_FILE))
        .unwrap();
    assert!(try_flock_exclusive(&live_lock_file).unwrap());
    assert!(is_locked_orphan_dir_live(&live_pool));

    let dead_pool = base.join(format!("{FNCALL_POOL_DIR_PREFIX}dead2222"));
    fs::create_dir_all(&dead_pool).unwrap();
    fs::write(dead_pool.join(FALLBACK_OWNER_LOCK_FILE), "pid=99999\n").unwrap();
    assert!(!is_locked_orphan_dir_live(&dead_pool));

    let legacy_old = base.join(format!("{FNCALL_POOL_DIR_PREFIX}legacyold3333"));
    fs::create_dir_all(&legacy_old).unwrap();
    set_path_mtime(&legacy_old, SystemTime::now() - Duration::from_secs(600));
    assert!(!is_locked_orphan_dir_live(&legacy_old));

    let legacy_fresh = base.join(format!("{FNCALL_POOL_DIR_PREFIX}legacynew4444"));
    fs::create_dir_all(&legacy_fresh).unwrap();

    let report = gc_orphan_fncall_pool_dirs_in(&base, Duration::from_secs(300));
    assert_eq!(
        report,
        OrphanCleanupReport {
            scanned: 4,
            removed: 2,
            skipped_live: 1,
            skipped_mounted: 0,
            skipped_recent_legacy: 1,
            errors: 0,
        }
    );
    assert!(live_pool.exists());
    assert!(!dead_pool.exists());
    assert!(!legacy_old.exists());
    assert!(legacy_fresh.exists());

    drop(live_lock_file);
    assert!(!is_locked_orphan_dir_live(&live_pool));
    let report2 = gc_orphan_fncall_pool_dirs_in(&base, Duration::from_secs(300));
    assert_eq!(report2.removed, 1);
    assert!(!live_pool.exists());

    let locked_cg = cg_root.join("stratabox-edge-live-1111");
    fs::create_dir_all(&locked_cg).unwrap();
    fs::write(locked_cg.join("cgroup.procs"), "").unwrap();
    fs::write(locked_cg.join("cgroup.events"), "populated 0\n").unwrap();
    let cg_lock = CgroupOwnerLock::try_acquire_in(&lock_dir, "stratabox-edge-live-1111")
        .unwrap()
        .expect("acquire cgroup lock");
    assert!(is_stratabox_cgroup_live_in(&locked_cg, &lock_dir));

    drop(cg_lock);
    assert!(!is_stratabox_cgroup_live_in(&locked_cg, &lock_dir));

    let pop_cg = cg_root.join("stratabox-edge-pop-2222");
    fs::create_dir_all(pop_cg.join("leaf")).unwrap();
    fs::write(pop_cg.join("cgroup.procs"), "").unwrap();
    fs::write(pop_cg.join("leaf/cgroup.procs"), "12345\n").unwrap();
    assert!(is_stratabox_cgroup_live_in(&pop_cg, &lock_dir));
}

#[test]
fn fc_workdir_orphan_gc_and_readonly_liveness_probes() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path().join("fc_tmp_root");
    fs::create_dir_all(&base).unwrap();

    let live_fc = base.join(format!("{FC_WORKDIR_DIR_PREFIX}live1111"));
    fs::create_dir_all(&live_fc).unwrap();
    let live_lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(live_fc.join(FALLBACK_OWNER_LOCK_FILE))
        .unwrap();
    assert!(try_flock_exclusive(&live_lock_file).unwrap());
    assert!(is_locked_orphan_dir_live(&live_fc));

    let dead_fc = base.join(format!("{FC_WORKDIR_DIR_PREFIX}dead2222"));
    fs::create_dir_all(&dead_fc).unwrap();
    fs::write(dead_fc.join(FALLBACK_OWNER_LOCK_FILE), "pid=99999\n").unwrap();
    fs::write(dead_fc.join("api.sock"), b"").unwrap();
    assert!(!is_locked_orphan_dir_live(&dead_fc));

    let legacy_old = base.join(format!("{FC_WORKDIR_DIR_PREFIX}legacyold3333"));
    fs::create_dir_all(&legacy_old).unwrap();
    fs::write(legacy_old.join("vsock.sock"), b"").unwrap();
    set_path_mtime(&legacy_old, SystemTime::now() - Duration::from_secs(600));
    assert!(!is_locked_orphan_dir_live(&legacy_old));

    let legacy_fresh = base.join(format!("{FC_WORKDIR_DIR_PREFIX}legacynew4444"));
    fs::create_dir_all(&legacy_fresh).unwrap();

    let unrelated = base.join("other-fc-dir");
    fs::create_dir_all(&unrelated).unwrap();
    let prefix_file = base.join(format!("{FC_WORKDIR_DIR_PREFIX}plainfile"));
    fs::write(&prefix_file, b"file").unwrap();
    let prefix_symlink = base.join(format!("{FC_WORKDIR_DIR_PREFIX}symlink"));
    std::os::unix::fs::symlink(&unrelated, &prefix_symlink).unwrap();

    let report =
        crate::LinuxStorageProvider::cleanup_orphan_fc_dirs_in(&base, Duration::from_secs(300));
    assert_eq!(
        report,
        OrphanCleanupReport {
            scanned: 4,
            removed: 2,
            skipped_live: 1,
            skipped_mounted: 0,
            skipped_recent_legacy: 1,
            errors: 0,
        }
    );
    assert!(live_fc.exists());
    assert!(!dead_fc.exists());
    assert!(!legacy_old.exists());
    assert!(legacy_fresh.exists());
    assert!(unrelated.exists());
    assert!(prefix_file.exists());
    assert!(fs::symlink_metadata(&prefix_symlink).is_ok());

    drop(live_lock_file);
    assert!(!is_locked_orphan_dir_live(&live_fc));
    let report2 = gc_orphan_fc_dirs_in(&base, Duration::from_secs(300));
    assert_eq!(report2.removed, 1);
    assert!(!live_fc.exists());

    let target_prefixes = vec![PathBuf::from("/tmp/stratabox-fc-aaa")];
    let fc_match = b"/usr/local/bin/firecracker\0--api-sock\0/tmp/stratabox-fc-aaa/api.sock\0";
    let fc_eq_match = b"firecracker\0--api-sock=/tmp/stratabox-fc-aaa/api.sock\0";
    let fc_sibling = b"/usr/local/bin/firecracker\0--api-sock\0/tmp/stratabox-fc-aaa1/api.sock\0";
    let non_fc = b"/bin/bash\0-c\0ls /tmp/stratabox-fc-aaa/api.sock\0";
    assert!(firecracker_cmdline_references_prefixes(
        fc_match,
        &target_prefixes
    ));
    assert!(firecracker_cmdline_references_prefixes(
        fc_eq_match,
        &target_prefixes
    ));
    assert!(!firecracker_cmdline_references_prefixes(
        fc_sibling,
        &target_prefixes
    ));
    assert!(!firecracker_cmdline_references_prefixes(
        non_fc,
        &target_prefixes
    ));
}
