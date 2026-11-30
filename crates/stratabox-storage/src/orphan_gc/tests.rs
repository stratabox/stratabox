mod pool_and_fc;

use super::dir_gc::{
    firecracker_cmdline_references_prefixes, gc_orphan_fallback_ext4_dirs_with_checker,
};
use super::*;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

fn set_path_mtime(path: &Path, target: SystemTime) {
    let dur = target
        .duration_since(UNIX_EPOCH)
        .expect("target after UNIX_EPOCH");
    let ts = libc::timespec {
        tv_sec: dur.as_secs() as libc::time_t,
        tv_nsec: dur.subsec_nanos() as libc::c_long,
    };
    let times = [ts, ts];
    let c_path = CString::new(path.as_os_str().as_bytes()).expect("valid CString path");
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(
        rc,
        0,
        "utimensat failed on {}: {}",
        path.display(),
        io::Error::last_os_error()
    );
}

#[test]
fn unlocked_orphan_dir_with_owner_lock_is_cleaned_up() {
    let base = TempDir::new().unwrap();
    let (orphan_dir, lock_file) = create_and_lock_fallback_ext4_dir(base.path()).unwrap();

    fs::create_dir_all(orphan_dir.join("images")).unwrap();
    fs::create_dir_all(orphan_dir.join("mounts/layers")).unwrap();
    fs::write(orphan_dir.join("images/base.erofs"), b"erofs-bytes").unwrap();
    assert!(orphan_dir.join(FALLBACK_OWNER_LOCK_FILE).exists());

    drop(lock_file);

    let report = gc_orphan_fallback_ext4_dirs_in(base.path(), DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD);
    assert_eq!(
        report,
        OrphanCleanupReport {
            scanned: 1,
            removed: 1,
            skipped_live: 0,
            skipped_mounted: 0,
            skipped_recent_legacy: 0,
            errors: 0,
        }
    );
    assert!(
        !orphan_dir.exists(),
        "unlocked orphan directory should have been removed"
    );
}

#[test]
fn live_locked_dir_is_not_touched_and_has_cloexec() {
    let base = TempDir::new().unwrap();
    let (live_dir, lock_file) = create_and_lock_fallback_ext4_dir(base.path()).unwrap();
    let sentinel = live_dir.join("sentinel.txt");
    fs::write(&sentinel, b"active-daemon-state").unwrap();

    let fd_flags = unsafe { libc::fcntl(lock_file.as_raw_fd(), libc::F_GETFD) };
    assert_ne!(fd_flags, -1);
    assert_ne!(
        fd_flags & libc::FD_CLOEXEC,
        0,
        "owner lock fd must have FD_CLOEXEC set"
    );

    let report_while_live =
        gc_orphan_fallback_ext4_dirs_in(base.path(), DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD);
    assert_eq!(
        report_while_live,
        OrphanCleanupReport {
            scanned: 1,
            removed: 0,
            skipped_live: 1,
            skipped_mounted: 0,
            skipped_recent_legacy: 0,
            errors: 0,
        }
    );
    assert!(live_dir.exists());
    assert_eq!(fs::read(&sentinel).unwrap(), b"active-daemon-state");

    drop(lock_file);
    let report_after_exit =
        gc_orphan_fallback_ext4_dirs_in(base.path(), DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD);
    assert_eq!(report_after_exit.removed, 1);
    assert!(!live_dir.exists());
}

#[test]
fn sigkilled_child_process_releases_flock_for_startup_cleanup() {
    if !Path::new("/usr/bin/flock").exists() {
        return;
    }

    let base = TempDir::new().unwrap();
    let victim_dir = base
        .path()
        .join(format!("{FALLBACK_EXT4_DIR_PREFIX}sigkillchild"));
    fs::create_dir_all(victim_dir.join("images")).unwrap();
    let lock_path = victim_dir.join(FALLBACK_OWNER_LOCK_FILE);
    fs::write(&lock_path, b"child-owner\n").unwrap();

    let mut child = Command::new("/usr/bin/flock")
        .arg("-F")
        .arg("-x")
        .arg(&lock_path)
        .arg("sleep")
        .arg("60")
        .spawn()
        .expect("spawn flock child process");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut child_locked = false;
    while Instant::now() < deadline {
        let probe = open_existing_lock_file(&lock_path).unwrap();
        if !try_flock_exclusive(&probe).unwrap() {
            child_locked = true;
            break;
        }
        drop(probe);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        child_locked,
        "child process failed to acquire flock in time"
    );

    let report_live =
        gc_orphan_fallback_ext4_dirs_in(base.path(), DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD);
    assert_eq!(report_live.skipped_live, 1);
    assert_eq!(report_live.removed, 0);
    assert!(victim_dir.exists());

    child.kill().expect("SIGKILL child");
    let _ = child.wait();

    let report_after_kill =
        gc_orphan_fallback_ext4_dirs_in(base.path(), DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD);
    assert_eq!(report_after_kill.removed, 1);
    assert_eq!(report_after_kill.skipped_live, 0);
    assert!(!victim_dir.exists());
}

#[test]
fn legacy_orphan_dir_respects_grace_period_and_ignores_unrelated_entries() {
    let base = TempDir::new().unwrap();

    let legacy_old = base
        .path()
        .join(format!("{FALLBACK_EXT4_DIR_PREFIX}legacyold"));
    fs::create_dir_all(legacy_old.join("images")).unwrap();
    fs::write(legacy_old.join("images/stale.erofs"), b"stale").unwrap();
    set_path_mtime(&legacy_old, SystemTime::now() - Duration::from_secs(600));

    let legacy_fresh = base
        .path()
        .join(format!("{FALLBACK_EXT4_DIR_PREFIX}legacyfresh"));
    fs::create_dir_all(&legacy_fresh).unwrap();
    fs::write(legacy_fresh.join("in_progress.tmp"), b"creating").unwrap();

    let legacy_future = base
        .path()
        .join(format!("{FALLBACK_EXT4_DIR_PREFIX}legacyfuture"));
    fs::create_dir_all(&legacy_future).unwrap();
    set_path_mtime(&legacy_future, SystemTime::now() + Duration::from_secs(600));

    let unrelated_dir = base.path().join("other-stratabox-dir");
    fs::create_dir_all(&unrelated_dir).unwrap();
    fs::write(unrelated_dir.join("keep.txt"), b"keep").unwrap();

    let prefix_file = base
        .path()
        .join(format!("{FALLBACK_EXT4_DIR_PREFIX}notadir"));
    fs::write(&prefix_file, b"plain-file").unwrap();

    let prefix_symlink = base
        .path()
        .join(format!("{FALLBACK_EXT4_DIR_PREFIX}symlink"));
    std::os::unix::fs::symlink(&unrelated_dir, &prefix_symlink).unwrap();

    let report = gc_orphan_fallback_ext4_dirs_in(base.path(), DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD);
    assert_eq!(
        report,
        OrphanCleanupReport {
            scanned: 3,
            removed: 1,
            skipped_live: 0,
            skipped_mounted: 0,
            skipped_recent_legacy: 2,
            errors: 0,
        }
    );

    assert!(
        !legacy_old.exists(),
        "expired legacy orphan must be removed"
    );
    assert!(
        legacy_fresh.exists(),
        "brand-new dir without lock must be kept"
    );
    assert!(legacy_future.exists(), "future-mtime dir must be kept");
    assert!(unrelated_dir.join("keep.txt").exists());
    assert!(prefix_file.exists());
    assert!(fs::symlink_metadata(&prefix_symlink).is_ok());
}

#[test]
fn mountinfo_parser_detects_mounts_sources_and_options_without_false_positives() {
    let prefix = vec![PathBuf::from("/var/tmp/stratabox-storage-ext4-abc123")];

    let unrelated = concat!(
        "26 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n",
        "90 26 8:1 /var/tmp/stratabox-storage-ext4-abc123456/mounts ",
        "/var/tmp/stratabox-storage-ext4-abc123456/mounts rw - ext4 /dev/sda1 rw\n",
    );
    assert!(!mountinfo_has_active_mount_under(&prefix, unrelated));

    let mounted_under = concat!(
        "91 26 8:1 /var/tmp/stratabox-storage-ext4-abc123/mounts ",
        "/var/tmp/stratabox-storage-ext4-abc123/mounts rw - ext4 /dev/sda1 rw\n",
    );
    assert!(mountinfo_has_active_mount_under(&prefix, mounted_under));

    let erofs_source = concat!(
        "92 26 0:55 / /mnt/elsewhere ro - erofs ",
        "/var/tmp/stratabox-storage-ext4-abc123/images/base.erofs ro\n",
    );
    assert!(mountinfo_has_active_mount_under(&prefix, erofs_source));

    let overlay_opt = concat!(
        "93 26 0:56 / /mnt/other_sbx rw - overlay overlay ",
        "rw,lowerdir=/mnt/a:/var/tmp/stratabox-storage-ext4-abc123/mounts/layers/l1,upperdir=/tmp/u,workdir=/tmp/w\n",
    );
    assert!(mountinfo_has_active_mount_under(&prefix, overlay_opt));

    let space_prefix = vec![PathBuf::from(
        "/var/tmp/dir with space/stratabox-storage-ext4-x",
    )];
    let escaped_mount = concat!(
        "94 26 0:57 / /var/tmp/dir\\040with\\040space/stratabox-storage-ext4-x/mounts ",
        "rw - tmpfs tmpfs rw\n",
    );
    assert!(mountinfo_has_active_mount_under(
        &space_prefix,
        escaped_mount
    ));
}

#[test]
fn mounted_orphans_and_mountinfo_errors_are_conservatively_skipped() {
    let base = TempDir::new().unwrap();

    let (locked_orphan, lock) = create_and_lock_fallback_ext4_dir(base.path()).unwrap();
    drop(lock);

    let legacy_orphan = base
        .path()
        .join(format!("{FALLBACK_EXT4_DIR_PREFIX}legacyoldmounted"));
    fs::create_dir_all(&legacy_orphan).unwrap();
    set_path_mtime(&legacy_orphan, SystemTime::now() - Duration::from_secs(600));

    let report_mounted = gc_orphan_fallback_ext4_dirs_with_checker(
        base.path(),
        DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD,
        |_| Ok(true),
    );
    assert_eq!(
        report_mounted,
        OrphanCleanupReport {
            scanned: 2,
            removed: 0,
            skipped_live: 0,
            skipped_mounted: 2,
            skipped_recent_legacy: 0,
            errors: 0,
        }
    );
    assert!(locked_orphan.exists());
    assert!(legacy_orphan.exists());

    let report_err = gc_orphan_fallback_ext4_dirs_with_checker(
        base.path(),
        DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD,
        |_| Err(io::Error::other("simulated procfs read failure")),
    );
    assert_eq!(report_err.removed, 0);
    assert_eq!(report_err.errors, 2);
    assert!(locked_orphan.exists());
    assert!(legacy_orphan.exists());
}

#[test]
fn non_fatal_lock_errors_do_not_abort_cleanup_of_other_orphans() {
    let base = TempDir::new().unwrap();

    let target_file = base.path().join("do_not_touch.txt");
    fs::write(&target_file, b"precious").unwrap();
    let bad_orphan = base
        .path()
        .join(format!("{FALLBACK_EXT4_DIR_PREFIX}symlinklock"));
    fs::create_dir_all(&bad_orphan).unwrap();
    std::os::unix::fs::symlink(&target_file, bad_orphan.join(FALLBACK_OWNER_LOCK_FILE)).unwrap();

    let (good_orphan, lock) = create_and_lock_fallback_ext4_dir(base.path()).unwrap();
    drop(lock);

    let report = gc_orphan_fallback_ext4_dirs_in(base.path(), DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD);
    assert_eq!(report.scanned, 2);
    assert_eq!(report.removed, 1);
    assert_eq!(report.errors, 1);
    assert!(!good_orphan.exists());
    assert!(bad_orphan.exists());
    assert_eq!(fs::read(&target_file).unwrap(), b"precious");

    let missing_report = gc_orphan_fallback_ext4_dirs_in(
        &base.path().join("does-not-exist"),
        DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD,
    );
    assert_eq!(missing_report, OrphanCleanupReport::default());
}

fn write_fake_cgroup(dir: &Path, procs: &str, events: Option<&str>) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("cgroup.procs"), procs).unwrap();
    if let Some(ev) = events {
        fs::write(dir.join("cgroup.events"), ev).unwrap();
    }
}

#[test]
fn cgroup_gc_removes_empty_orphans_and_nested_leaves_while_protecting_active_and_unrelated() {
    let tmp = TempDir::new().unwrap();
    let cg_root = tmp.path().join("cgroup");
    let lock_dir = tmp.path().join("locks");
    fs::create_dir_all(&cg_root).unwrap();
    fs::create_dir_all(&lock_dir).unwrap();

    let empty_orphan = cg_root.join("stratabox-edge-dead-1111");
    write_fake_cgroup(&empty_orphan, "", Some("populated 0\nfrozen 0\n"));

    let nested_orphan = cg_root.join("stratabox-edge-dead-2222");
    write_fake_cgroup(&nested_orphan, "", Some("populated 0\nfrozen 0\n"));
    write_fake_cgroup(
        &nested_orphan.join("sbx-leaf-1"),
        "",
        Some("populated 0\nfrozen 0\n"),
    );
    write_fake_cgroup(
        &nested_orphan.join("sbx-leaf-2/sub"),
        "",
        Some("populated 0\nfrozen 0\n"),
    );
    write_fake_cgroup(
        &nested_orphan.join("sbx-leaf-2"),
        "",
        Some("populated 0\nfrozen 0\n"),
    );

    let populated_cg = cg_root.join("stratabox-edge-busy-3333");
    write_fake_cgroup(&populated_cg, "", Some("populated 1\nfrozen 0\n"));

    let procs_cg = cg_root.join("stratabox-edge-procs-4444");
    write_fake_cgroup(&procs_cg, "12345\n", Some("populated 0\nfrozen 0\n"));

    let nested_busy = cg_root.join("stratabox-edge-nestedbusy-5555");
    write_fake_cgroup(&nested_busy, "", Some("populated 0\nfrozen 0\n"));
    write_fake_cgroup(
        &nested_busy.join("leaf-active"),
        "99999\n",
        Some("populated 1\nfrozen 0\n"),
    );

    let skip_cg = cg_root.join("stratabox-edge-self-6666");
    write_fake_cgroup(&skip_cg, "", Some("populated 0\nfrozen 0\n"));

    let locked_cg = cg_root.join("stratabox-edge-locked-7777");
    write_fake_cgroup(&locked_cg, "", Some("populated 0\nfrozen 0\n"));
    let live_lock = CgroupOwnerLock::try_acquire_in(&lock_dir, "stratabox-edge-locked-7777")
        .unwrap()
        .expect("acquire live cgroup lock");

    let broken_cg = cg_root.join("stratabox-edge-broken-8888");
    fs::create_dir_all(&broken_cg).unwrap();
    fs::write(broken_cg.join("cgroup.events"), "populated 0\n").unwrap();

    let unrelated = cg_root.join("system.slice");
    write_fake_cgroup(&unrelated, "", Some("populated 0\n"));
    let plain_stratabox = cg_root.join("stratabox");
    write_fake_cgroup(&plain_stratabox, "", Some("populated 0\n"));
    let sym_cg = cg_root.join("stratabox-symlink-9999");
    std::os::unix::fs::symlink(&unrelated, &sym_cg).unwrap();

    let report = gc_orphan_stratabox_cgroups_in_with_locks(
        &cg_root,
        &lock_dir,
        &["stratabox-edge-self-6666".to_string()],
    );
    assert_eq!(
        report,
        CgroupCleanupReport {
            scanned: 8,
            removed: 2,
            skipped_populated: 3,
            skipped_active: 2,
            errors: 1,
        }
    );

    assert!(!empty_orphan.exists());
    assert!(!nested_orphan.exists());
    assert!(populated_cg.exists());
    assert!(procs_cg.exists());
    assert!(nested_busy.join("leaf-active").exists());
    assert!(skip_cg.exists());
    assert!(locked_cg.exists());
    assert!(broken_cg.exists());
    assert!(unrelated.exists());
    assert!(plain_stratabox.exists());
    assert!(fs::symlink_metadata(&sym_cg).is_ok());

    let lock_path = live_lock.lock_path().to_path_buf();
    assert!(lock_path.exists());
    drop(live_lock);

    let report2 = gc_orphan_stratabox_cgroups_in_with_locks(
        &cg_root,
        &lock_dir,
        &["stratabox-edge-self-6666".to_string()],
    );
    assert_eq!(report2.removed, 1);
    assert!(!locked_cg.exists());
    assert!(
        !lock_path.exists(),
        "stale lockfile must be unlinked after cgroup rmdir"
    );

    let extra_orphan = cg_root.join("stratabox-edge-public-in-0001");
    write_fake_cgroup(&extra_orphan, "", Some("populated 0\n"));
    let report3 =
        gc_orphan_stratabox_cgroups_in(&cg_root, &["stratabox-edge-self-6666".to_string()]);
    assert_eq!(report3.removed, 1);
    assert_eq!(report3.skipped_active, 1);
    assert!(!extra_orphan.exists());
    assert!(skip_cg.exists());
}
