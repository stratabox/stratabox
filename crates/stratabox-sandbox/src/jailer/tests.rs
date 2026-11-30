use super::inspect::{
    collect_mounts_under_from_mountinfo, parse_root_mount_source, unescape_mountinfo_path,
};
use super::root::normalize_jail_rel_path;
use super::*;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[test]
fn jail_id_sanitization_and_generation_constraints() {
    assert_eq!(sanitize_jail_id("sb-1234-abc"), "sb-1234-abc");

    let with_special = sanitize_jail_id("edge_01:uvm/9f8e.1");
    assert!(with_special.len() <= MAX_JAIL_ID_LEN);
    assert!(with_special
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-'));

    assert_ne!(sanitize_jail_id("sb_a"), sanitize_jail_id("sb.a"));

    let long_a = format!("sandbox-{}-alpha", "a".repeat(80));
    let long_b = format!("sandbox-{}-bravo", "a".repeat(80));
    let sa = sanitize_jail_id(&long_a);
    let sb = sanitize_jail_id(&long_b);
    assert!(sa.len() <= MAX_JAIL_ID_LEN);
    assert!(sb.len() <= MAX_JAIL_ID_LEN);
    assert_ne!(sa, sb);

    let g1 = generation_jail_id("edge01_uvm_abcdef1234", 1);
    let g2 = generation_jail_id("edge01_uvm_abcdef1234", 2);
    assert_ne!(g1, g2);
    assert!(g1.ends_with("-g1"));
    assert!(g2.ends_with("-g2"));
    assert!(g1.len() <= MAX_JAIL_ID_LEN);
    assert!(g1.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
}

#[test]
fn jailer_mode_resolution_and_parsing() {
    assert_eq!("auto".parse::<JailerMode>().unwrap(), JailerMode::Auto);
    assert_eq!(
        "required".parse::<JailerMode>().unwrap(),
        JailerMode::Required
    );
    assert_eq!(
        "disabled".parse::<JailerMode>().unwrap(),
        JailerMode::Disabled
    );
    assert!("bogus".parse::<JailerMode>().is_err());

    let tmp = tempfile::NamedTempFile::new().unwrap();
    let cfg = FirecrackerJailerConfig {
        mode: JailerMode::Auto,
        jailer_bin: tmp.path().to_path_buf(),
        ..Default::default()
    };
    assert!(cfg.should_use_jailer_with_euid(true).unwrap());
    assert!(!cfg.should_use_jailer_with_euid(false).unwrap());

    let req_cfg = FirecrackerJailerConfig {
        mode: JailerMode::Required,
        jailer_bin: tmp.path().to_path_buf(),
        ..Default::default()
    };
    assert!(req_cfg.should_use_jailer_with_euid(true).unwrap());
    assert!(req_cfg.should_use_jailer_with_euid(false).is_err());

    let missing_req = FirecrackerJailerConfig {
        mode: JailerMode::Required,
        jailer_bin: PathBuf::from("/nonexistent/stratabox/jailer"),
        ..Default::default()
    };
    assert!(missing_req.should_use_jailer_with_euid(true).is_err());

    let disabled = FirecrackerJailerConfig {
        mode: JailerMode::Disabled,
        jailer_bin: PathBuf::from("/nonexistent/stratabox/jailer"),
        ..Default::default()
    };
    assert!(!disabled.should_use_jailer_with_euid(true).unwrap());
}

#[test]
fn jail_rel_path_normalization_rejects_traversal() {
    assert_eq!(
        normalize_jail_rel_path(Path::new("/layers/pmem0.erofs")).unwrap(),
        PathBuf::from("layers/pmem0.erofs")
    );
    assert_eq!(
        normalize_jail_rel_path(Path::new("vmlinux")).unwrap(),
        PathBuf::from("vmlinux")
    );
    assert!(normalize_jail_rel_path(Path::new("../etc/passwd")).is_err());
    assert!(normalize_jail_rel_path(Path::new("/layers/../../etc/shadow")).is_err());
    assert!(normalize_jail_rel_path(Path::new("/")).is_err());
    assert!(normalize_jail_rel_path(Path::new("")).is_err());
}

#[test]
fn parse_mountinfo_unescapes_and_finds_root() {
    let sample = "9406 9311 259:3 /var/tmp/stratabox-jailer/firecracker/vm-1/root / rw,relatime master:1 - ext4 /dev/nvme0n1p2 rw\n\
                  9407 9406 0:47 /layer\\040a.erofs /layers/pmem0.erofs ro - tmpfs tmpfs rw\n";
    assert_eq!(
        parse_root_mount_source(sample).as_deref(),
        Some("/var/tmp/stratabox-jailer/firecracker/vm-1/root")
    );
    assert_eq!(unescape_mountinfo_path("/a\\040b\\134c"), "/a b\\c");

    let host_mi = "100 44 0:47 /a /var/tmp/j/firecracker/vm-1/root/initrd.cpio ro - tmpfs tmpfs rw\n\
                   101 44 0:47 /b /var/tmp/j/firecracker/vm-1/root/layers/pmem0.erofs ro - tmpfs tmpfs rw\n\
                   102 44 0:47 /c /var/tmp/j/firecracker/vm-10/root/initrd.cpio ro - tmpfs tmpfs rw\n";
    let under = collect_mounts_under_from_mountinfo(
        host_mi,
        &[PathBuf::from("/var/tmp/j/firecracker/vm-1")],
    );
    assert_eq!(
        under,
        vec![
            PathBuf::from("/var/tmp/j/firecracker/vm-1/root/layers/pmem0.erofs"),
            PathBuf::from("/var/tmp/j/firecracker/vm-1/root/initrd.cpio"),
        ]
    );
}

#[test]
fn is_chroot_isolated_authoritative_inode_and_boundary_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let expected_root = tmp.path().join("firecracker/vm-1/root");
    fs::create_dir_all(&expected_root).unwrap();
    let exp_meta = fs::metadata(&expected_root).unwrap();

    let base_status = |dev_ino: Option<(u64, u64)>, mnt_root: Option<&str>| JailSecurityStatus {
        pid: 9999,
        real_uid: DEFAULT_JAILER_UID,
        effective_uid: DEFAULT_JAILER_UID,
        saved_uid: DEFAULT_JAILER_UID,
        fs_uid: DEFAULT_JAILER_UID,
        real_gid: DEFAULT_JAILER_GID,
        effective_gid: DEFAULT_JAILER_GID,
        saved_gid: DEFAULT_JAILER_GID,
        fs_gid: DEFAULT_JAILER_GID,
        seccomp_mode: 2,
        max_thread_seccomp_mode: 2,
        all_threads_seccomp_filter: true,
        threads: Vec::new(),
        cap_eff_hex: "0000000000000000".to_string(),
        proc_root_link: PathBuf::from("/"),
        proc_root_dev_ino: dev_ino,
        root_mount_source_path: mnt_root.map(str::to_string),
        isolated_mount_ns: true,
    };

    let exp_str = fs::canonicalize(&expected_root)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let mismatch = base_status(
        Some((exp_meta.dev(), exp_meta.ino().wrapping_add(1))),
        Some(&exp_str),
    );
    assert!(!mismatch.is_chroot_isolated(&expected_root));

    let exact_ino = base_status(Some((exp_meta.dev(), exp_meta.ino())), None);
    assert!(exact_ino.is_chroot_isolated(&expected_root));

    assert!(!base_status(None, Some("/")).is_chroot_isolated(&expected_root));
    assert!(!base_status(None, Some("/root")).is_chroot_isolated(&expected_root));
    assert!(!base_status(None, Some("/m-1/root")).is_chroot_isolated(&expected_root));

    assert!(base_status(None, Some(&exp_str)).is_chroot_isolated(&expected_root));
    assert!(base_status(None, Some("/firecracker/vm-1/root")).is_chroot_isolated(&expected_root));
}

#[test]
fn chroot_base_dir_preserves_sticky_bit_permissions() {
    let tmp = tempfile::tempdir().unwrap();
    let sticky_base = tmp.path().join("sticky-tmp");
    fs::create_dir(&sticky_base).unwrap();
    fs::set_permissions(&sticky_base, fs::Permissions::from_mode(0o1777)).unwrap();

    let cfg = FirecrackerJailerConfig {
        chroot_base_dir: sticky_base.clone(),
        ..Default::default()
    };
    let _jail =
        JailedSandboxRoot::new(cfg, Path::new("/usr/local/bin/firecracker"), "sticky-check")
            .unwrap();

    let mode_after = fs::metadata(&sticky_base).unwrap().mode() & 0o7777;
    assert_eq!(
        mode_after, 0o1777,
        "chroot_base_dir sticky/write bits must be preserved (got {:o})",
        mode_after
    );
}
