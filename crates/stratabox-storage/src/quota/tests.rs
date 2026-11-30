use super::loopback::parse_mountinfo_for_path;
use super::project_quota::{
    is_project_quota_unsupported_errno, qcmd, PRJQUOTA, Q_GETQUOTA, Q_SETQUOTA, Q_XGETQSTATV,
    Q_XGETQUOTA, Q_XSETQLIM,
};
use super::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;

#[test]
fn projid_pool_concurrent_uniqueness_exhaustion_and_reuse() {
    let pool = Arc::new(ProjectIdPool::new(10_000, 10_063).unwrap());
    assert_eq!(pool.capacity(), 64);
    assert_eq!(pool.available_count(), 64);
    assert_eq!(pool.in_use_count(), 0);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = Arc::clone(&pool);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut ids = Vec::with_capacity(8);
            for _ in 0..8 {
                ids.push(p.allocate().expect("pool has capacity"));
            }
            ids
        }));
    }

    let mut all_ids = Vec::with_capacity(64);
    for h in handles {
        all_ids.extend(h.join().unwrap());
    }

    let unique: HashSet<u32> = all_ids.iter().copied().collect();
    assert_eq!(
        unique.len(),
        64,
        "every concurrent allocation must be unique"
    );
    for &id in &unique {
        assert!((10_000..=10_063).contains(&id));
    }
    assert_eq!(pool.in_use_count(), 64);
    assert_eq!(pool.available_count(), 0);

    let err = pool.allocate().unwrap_err();
    assert_eq!(
        err.code,
        stratabox_proto::error::ErrorCode::ResourceExhausted
    );

    let first = all_ids[0];
    assert!(pool.release(first));
    assert!(!pool.release(first), "double release must return false");
    assert!(!pool.release(999), "out-of-range release must return false");
    assert_eq!(pool.in_use_count(), 63);
    assert_eq!(pool.available_count(), 1);

    let reused = pool.allocate().unwrap();
    assert_eq!(reused, first);
    assert_eq!(pool.in_use_count(), 64);

    for id in all_ids {
        assert!(pool.release(id));
    }
    assert_eq!(pool.in_use_count(), 0);
    assert_eq!(pool.available_count(), 64);
}

#[test]
fn projid_pool_rejects_zero_or_inverted_range() {
    assert!(ProjectIdPool::new(0, 10).is_err());
    assert!(ProjectIdPool::new(20, 10).is_err());
    let singleton = ProjectIdPool::new(42, 42).unwrap();
    assert_eq!(singleton.allocate().unwrap(), 42);
    assert!(singleton.allocate().is_err());
    assert!(singleton.release(42));
    assert_eq!(singleton.allocate().unwrap(), 42);
}

#[test]
fn quota_limits_conversion_and_bounds() {
    let tiny = ScratchQuotaLimits::from_mb(1);
    assert_eq!(tiny.quota_mb, 1);
    assert_eq!(tiny.bytes_hard, 1024 * 1024);
    assert_eq!(tiny.blocks_1k_hard, 1024);
    assert_eq!(tiny.blocks_512b_hard, 2048);
    assert_eq!(tiny.inodes_hard, MIN_INODE_LIMIT);
    assert_eq!(tiny.loopback_ext4_mb(), MIN_LOOPBACK_EXT4_MB);

    let small = ScratchQuotaLimits::from_mb(8);
    assert_eq!(small.bytes_hard, 8 * 1024 * 1024);
    assert_eq!(small.blocks_1k_hard, 8 * 1024);
    assert_eq!(small.blocks_512b_hard, 8 * 2048);
    assert_eq!(small.inodes_hard, 1_024);
    assert_eq!(small.loopback_ext4_mb(), 8);

    let med = ScratchQuotaLimits::from_mb(64);
    assert_eq!(med.blocks_1k_hard, 65_536);
    assert_eq!(med.blocks_512b_hard, 131_072);
    assert_eq!(med.inodes_hard, 8_192);
    assert_eq!(med.loopback_ext4_mb(), 64);

    let large = ScratchQuotaLimits::from_mb(4096);
    assert_eq!(large.bytes_hard, 4096 * 1024 * 1024);
    assert_eq!(large.blocks_1k_hard, 4096 * 1024);
    assert_eq!(large.blocks_512b_hard, 4096 * 2048);
    assert_eq!(large.inodes_hard, MAX_INODE_LIMIT);

    let huge = ScratchQuotaLimits::from_mb(u64::MAX);
    assert_eq!(huge.bytes_hard, u64::MAX);
    assert_eq!(huge.blocks_1k_hard, u64::MAX);
    assert_eq!(huge.blocks_512b_hard, u64::MAX);
    assert_eq!(huge.inodes_hard, MAX_INODE_LIMIT);
}

#[test]
fn mountinfo_parser_resolves_deepest_mount_and_bind_device() {
    let sample = "\
22 1 259:2 / / rw,relatime - ext4 /dev/nvme0n1p2 rw
45 22 259:5 / /var/lib/stratabox/runtime rw,noatime - xfs /dev/nvme1n1p1 rw,pquota
88 45 259:5 /storage/mounts /var/lib/stratabox/runtime/storage/mounts rw,noatime - xfs /dev/nvme1n1p1 rw,pquota
91 22 0:47 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=14516260k
";
    let resolved = parse_mountinfo_for_path(
        Path::new("/var/lib/stratabox/runtime/storage/mounts/sandboxes/sbx-1/scratch"),
        Some((259, 5)),
        sample,
    )
    .unwrap();
    assert_eq!(resolved.fstype, "xfs");
    assert_eq!(resolved.mount_source, "/dev/nvme1n1p1");
    assert_eq!(
        resolved.mount_point,
        PathBuf::from("/var/lib/stratabox/runtime/storage/mounts")
    );

    let tmp = parse_mountinfo_for_path(Path::new("/tmp/some/dir"), Some((0, 47)), sample).unwrap();
    assert_eq!(tmp.fstype, "tmpfs");
}

#[test]
fn quota_cmd_and_abi_constants_match_linux_headers() {
    assert_eq!(qcmd(Q_SETQUOTA, PRJQUOTA), 0x8000_0802_u32 as libc::c_int);
    assert_eq!(qcmd(Q_GETQUOTA, PRJQUOTA), 0x8000_0702_u32 as libc::c_int);
    assert_eq!(qcmd(Q_XSETQLIM, PRJQUOTA), 0x0058_0402_i32);
    assert_eq!(qcmd(Q_XGETQUOTA, PRJQUOTA), 0x0058_0302_i32);
    assert_eq!(qcmd(Q_XGETQSTATV, PRJQUOTA), 0x0058_0802_i32);

    assert!(is_project_quota_unsupported_errno(libc::ENOSYS));
    assert!(is_project_quota_unsupported_errno(libc::ENOPKG));
    assert!(is_project_quota_unsupported_errno(libc::EOPNOTSUPP));
    assert!(is_project_quota_unsupported_errno(libc::EINVAL));
    assert!(is_project_quota_unsupported_errno(libc::ESRCH));
    assert!(is_project_quota_unsupported_errno(libc::ENOTTY));
    assert!(!is_project_quota_unsupported_errno(libc::EIO));
    assert!(!is_project_quota_unsupported_errno(libc::ENOSPC));
}
