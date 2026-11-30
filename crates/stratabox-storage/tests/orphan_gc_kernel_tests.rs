//! Integration tests for `flock`-protected fallback ext4 roots, mountinfo-guarded orphan directory
//! cleanup, and kernel cgroup v2 orphan garbage collection.

mod common;

use common::{find_mountinfo_lines_containing, temp_ext4_dir};
use std::fs;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use stratabox_storage::{
    gc_orphan_stratabox_cgroups, mount_tmpfs_scratch, unmount_clean, CgroupOwnerLock,
    LinuxStorageProvider, CGROUP_V2_ROOT, DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD,
    FALLBACK_EXT4_DIR_PREFIX, FALLBACK_OWNER_LOCK_FILE,
};

#[tokio::test]
async fn fallback_ext4_owner_lock_protects_live_providers_and_cleans_orphans_on_startup() {
    let fallback_base = stratabox_storage::fs_util::writable_fallback_base_dir();

    let tmpfs1 = tempfile::Builder::new()
        .prefix("stratabox-tmpfs-gc1-")
        .tempdir_in("/tmp")
        .unwrap();
    let tmpfs2 = tempfile::Builder::new()
        .prefix("stratabox-tmpfs-gc2-")
        .tempdir_in("/tmp")
        .unwrap();
    let tmpfs3 = tempfile::Builder::new()
        .prefix("stratabox-tmpfs-gc3-")
        .tempdir_in("/tmp")
        .unwrap();

    let provider1 = LinuxStorageProvider::new(tmpfs1.path().join("store")).unwrap();
    let ext4_1 = provider1.ext4_root().to_path_buf();
    assert!(
        ext4_1.starts_with(&fallback_base)
            && ext4_1
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(FALLBACK_EXT4_DIR_PREFIX),
        "expected fallback dir under {}, got {}",
        fallback_base.display(),
        ext4_1.display()
    );
    let lock1 = ext4_1.join(FALLBACK_OWNER_LOCK_FILE);
    assert!(lock1.exists(), "live fallback dir must contain .owner.lock");

    {
        let probe = fs::File::open(&lock1).unwrap();
        let rc = unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(
            rc, -1,
            "live provider .owner.lock must reject concurrent LOCK_EX"
        );
        let err = std::io::Error::last_os_error().raw_os_error();
        assert!(
            err == Some(libc::EWOULDBLOCK) || err == Some(libc::EAGAIN),
            "expected EWOULDBLOCK/EAGAIN, got {err:?}"
        );
    }

    let provider2 = LinuxStorageProvider::new(tmpfs2.path().join("store")).unwrap();
    let ext4_2 = provider2.ext4_root().to_path_buf();
    assert_ne!(ext4_1, ext4_2);
    assert!(
        ext4_1.exists(),
        "provider #2 startup must never delete live provider #1 dir"
    );
    assert!(ext4_2.exists());

    let orphan_dir = fallback_base.join(format!(
        "{FALLBACK_EXT4_DIR_PREFIX}testorphan{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(orphan_dir.join("images")).unwrap();
    fs::write(orphan_dir.join("images/stale.erofs"), b"dead-daemon").unwrap();
    fs::write(orphan_dir.join(FALLBACK_OWNER_LOCK_FILE), b"pid=999999\n").unwrap();

    let provider3 = LinuxStorageProvider::new(tmpfs3.path().join("store")).unwrap();
    let ext4_3 = provider3.ext4_root().to_path_buf();
    assert!(
        !orphan_dir.exists(),
        "unlocked orphan {} must be removed on provider startup",
        orphan_dir.display()
    );
    assert!(ext4_1.exists(), "live provider #1 must remain intact");
    assert!(ext4_2.exists(), "live provider #2 must remain intact");
    assert!(ext4_3.exists(), "live provider #3 must remain intact");

    let report = LinuxStorageProvider::cleanup_orphan_fallback_dirs();
    assert!(
        report.skipped_live >= 3,
        "expected >= 3 live fallback dirs skipped, got {report:?}"
    );
    assert!(ext4_1.exists() && ext4_2.exists() && ext4_3.exists());

    drop(provider1);
    drop(provider2);
    drop(provider3);
    assert!(!ext4_1.exists());
    assert!(!ext4_2.exists());
    assert!(!ext4_3.exists());
    assert!(
        find_mountinfo_lines_containing(ext4_1.file_name().unwrap().to_str().unwrap()).is_empty()
    );
    assert!(
        find_mountinfo_lines_containing(ext4_2.file_name().unwrap().to_str().unwrap()).is_empty()
    );
    assert!(
        find_mountinfo_lines_containing(ext4_3.file_name().unwrap().to_str().unwrap()).is_empty()
    );
}

#[tokio::test]
async fn orphan_cleanup_skips_real_kernel_mount_until_unmounted() {
    struct UnmountGuard(PathBuf);
    impl Drop for UnmountGuard {
        fn drop(&mut self) {
            let _ = unmount_clean(&self.0);
        }
    }

    let base = temp_ext4_dir("stratabox-test-orphan-mnt-");
    let orphan = base
        .path()
        .join(format!("{FALLBACK_EXT4_DIR_PREFIX}stillmounted"));
    let mounted_sub = orphan.join("mounts/active_tmpfs");
    fs::create_dir_all(&mounted_sub).unwrap();
    fs::write(orphan.join(FALLBACK_OWNER_LOCK_FILE), b"pid=424242\n").unwrap();

    mount_tmpfs_scratch(&mounted_sub, 16).unwrap();
    let guard = UnmountGuard(mounted_sub.clone());
    fs::write(mounted_sub.join("inside_mount.txt"), b"must-survive").unwrap();

    let report_mounted = LinuxStorageProvider::cleanup_orphan_fallback_dirs_in(
        base.path(),
        DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD,
    );
    assert_eq!(report_mounted.scanned, 1);
    assert_eq!(report_mounted.skipped_mounted, 1);
    assert_eq!(report_mounted.removed, 0);
    assert!(orphan.exists());
    assert_eq!(
        fs::read_to_string(mounted_sub.join("inside_mount.txt")).unwrap(),
        "must-survive"
    );

    drop(guard);
    let report_after_umount = LinuxStorageProvider::cleanup_orphan_fallback_dirs_in(
        base.path(),
        DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD,
    );
    assert_eq!(report_after_umount.scanned, 1);
    assert_eq!(report_after_umount.removed, 1);
    assert_eq!(report_after_umount.skipped_mounted, 0);
    assert!(!orphan.exists());
}

#[tokio::test]
async fn orphan_cgroup_gc_cleans_real_kernel_empty_orphans_while_protecting_locked_slices() {
    let cg_root = Path::new(CGROUP_V2_ROOT);
    if !cg_root.join("cgroup.controllers").exists() {
        return;
    }

    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let orphan_name = format!("stratabox-test-gc-orphan-{suffix}");
    let live_name = format!("stratabox-test-gc-live-{suffix}");
    let pop_name = format!("stratabox-test-gc-pop-{suffix}");

    let orphan_dir = cg_root.join(&orphan_name);
    let orphan_leaf = orphan_dir.join("leaf-empty");
    let live_dir = cg_root.join(&live_name);
    let pop_dir = cg_root.join(&pop_name);
    let pop_leaf = pop_dir.join("leaf-active");

    struct PopChildGuard {
        child: Option<std::process::Child>,
        pop_leaf: PathBuf,
        pop_dir: PathBuf,
        live_dir: PathBuf,
    }
    impl Drop for PopChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = fs::remove_dir(&self.pop_leaf);
            let _ = fs::remove_dir(&self.pop_dir);
            let _ = fs::remove_dir(&self.live_dir);
        }
    }

    let live_lock = CgroupOwnerLock::try_acquire(&live_name)
        .expect("acquire cgroup owner lock")
        .expect("fresh lock must succeed");
    fs::create_dir_all(&live_dir).expect("create real kernel live cgroup");

    let pop_init_lock = CgroupOwnerLock::try_acquire(&pop_name)
        .expect("acquire temp pop lock")
        .expect("fresh pop lock");
    fs::create_dir_all(&pop_leaf).expect("create real kernel populated cgroup leaf");
    let child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep child for populated cgroup");
    fs::write(pop_leaf.join("cgroup.procs"), format!("{}\n", child.id()))
        .expect("attach child pid to populated cgroup leaf");
    pop_init_lock.unlock_and_remove();
    let mut pop_guard = PopChildGuard {
        child: Some(child),
        pop_leaf: pop_leaf.clone(),
        pop_dir: pop_dir.clone(),
        live_dir: live_dir.clone(),
    };

    let orphan_lock = CgroupOwnerLock::try_acquire(&orphan_name)
        .expect("acquire orphan lock")
        .expect("fresh orphan lock");
    let orphan_lock_path = orphan_lock.lock_path().to_path_buf();
    fs::create_dir_all(&orphan_leaf).expect("create real kernel orphan cgroup + leaf");
    drop(orphan_lock);

    let work = temp_ext4_dir("stratabox-test-cg-gc-");
    let provider = LinuxStorageProvider::new(work.path().join("store")).unwrap();
    for _ in 0..20 {
        let _ = gc_orphan_stratabox_cgroups();
        if !orphan_dir.exists() && !orphan_lock_path.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        !orphan_dir.exists(),
        "empty kernel orphan {} must be removed on startup GC",
        orphan_dir.display()
    );
    assert!(
        !orphan_lock_path.exists(),
        "stale orphan lockfile {} must be unlinked after rmdir",
        orphan_lock_path.display()
    );
    assert!(
        live_dir.exists(),
        "locked live cgroup {} must remain untouched",
        live_dir.display()
    );
    assert!(
        pop_dir.exists() && pop_leaf.exists(),
        "populated cgroup {} must remain untouched",
        pop_dir.display()
    );
    drop(provider);

    let live_lock_path = live_lock.lock_path().to_path_buf();
    drop(live_lock);
    if let Some(mut c) = pop_guard.child.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    for _ in 0..20 {
        let _ = gc_orphan_stratabox_cgroups();
        if !live_dir.exists() && !live_lock_path.exists() && !pop_dir.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        !live_dir.exists(),
        "released cgroup {} must be removed",
        live_dir.display()
    );
    assert!(
        !live_lock_path.exists(),
        "live lockfile must be unlinked after rmdir"
    );
    assert!(
        !pop_dir.exists(),
        "drained cgroup {} must be removed",
        pop_dir.display()
    );

    let remaining: Vec<_> = fs::read_dir(cg_root)
        .unwrap()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n == orphan_name || n == live_name || n == pop_name
        })
        .collect();
    assert!(
        remaining.is_empty(),
        "expected 0 leftover test cgroups, found {remaining:?}"
    );
}
