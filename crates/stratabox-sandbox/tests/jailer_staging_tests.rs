//! Unit and kernel staging tests for `FirecrackerJailerConfig`, `JailedSandboxRoot`
//! hardlink and cross-FS bind-mount staging, crash-recovery mount cleanup, and `SandboxTapLink`
//! UID/GID ownership assignment.

mod common;

use common::jailer_helpers::{host_jailer_path, TapGuard, TempDirGuard};
use common::mountinfo_contains;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use stratabox_sandbox::firecracker::DEFAULT_FIRECRACKER_BIN;
use stratabox_sandbox::jailer::{
    default_firecracker_jailer_path, generation_jail_id, is_effective_root, sanitize_jail_id,
    FirecrackerJailerConfig, JailedSandboxRoot, JailerMode, StagingMethod,
    DEFAULT_JAILER_CGROUP_VERSION, DEFAULT_JAILER_CHROOT_BASE_DIR, DEFAULT_JAILER_GID,
    DEFAULT_JAILER_NOFILE_LIMIT, DEFAULT_JAILER_UID, MAX_JAIL_ID_LEN,
};
use stratabox_sandbox::network::{SandboxTapLink, ServiceEndpointRegistry};

#[test]
fn config_defaults_command_args_and_no_seccomp_guard() {
    let cfg = FirecrackerJailerConfig::default();
    assert_eq!(cfg.mode, JailerMode::Auto);
    assert_eq!(
        cfg.chroot_base_dir,
        PathBuf::from(DEFAULT_JAILER_CHROOT_BASE_DIR)
    );
    assert_eq!(cfg.uid, DEFAULT_JAILER_UID);
    assert_eq!(cfg.gid, DEFAULT_JAILER_GID);
    assert!(!cfg.new_pid_ns);
    assert_eq!(cfg.resource_limit_nofile, DEFAULT_JAILER_NOFILE_LIMIT);
    assert_eq!(cfg.resource_limit_fsize, None);
    assert_eq!(cfg.cgroup_version, DEFAULT_JAILER_CGROUP_VERSION);

    if host_jailer_path().is_file() {
        let discovered = default_firecracker_jailer_path();
        assert!(
            discovered.is_file(),
            "expected default_firecracker_jailer_path() to locate existing jailer binary, got {}",
            discovered.display()
        );
    }

    let tmp_base = tempfile::tempdir().unwrap();
    let cfg_custom = FirecrackerJailerConfig {
        mode: JailerMode::Required,
        jailer_bin: host_jailer_path(),
        chroot_base_dir: tmp_base.path().to_path_buf(),
        uid: 65_534,
        gid: 65_534,
        new_pid_ns: false,
        resource_limit_nofile: 4096,
        resource_limit_fsize: Some(1024 * 1024 * 512),
        cgroup_version: 2,
    };

    let root = JailedSandboxRoot::for_generation(
        cfg_custom,
        Path::new(DEFAULT_FIRECRACKER_BIN),
        "edge01_uvm_99aabb",
        1,
    )
    .unwrap();

    assert!(root.jail_id().ends_with("-g1"));
    assert!(root.jail_id().len() <= MAX_JAIL_ID_LEN);
    assert_eq!(root.exec_basename(), "firecracker");
    assert_eq!(
        root.root_dir(),
        tmp_base
            .path()
            .join("firecracker")
            .join(root.jail_id())
            .join("root")
    );

    let extra = vec![
        "--api-sock".to_string(),
        "/api.sock".to_string(),
        "--config-file".to_string(),
        "/fc-config.json".to_string(),
    ];
    let args = root
        .jailer_args(Path::new(DEFAULT_FIRECRACKER_BIN), &extra)
        .unwrap();
    assert!(args.windows(2).any(|w| w == ["--id", root.jail_id()]));
    assert!(args
        .windows(2)
        .any(|w| w == ["--exec-file", DEFAULT_FIRECRACKER_BIN]));
    assert!(args.windows(2).any(|w| w == ["--uid", "65534"]));
    assert!(args.windows(2).any(|w| w == ["--gid", "65534"]));
    assert!(args.windows(2).any(|w| w == ["--cgroup-version", "2"]));
    assert!(args
        .windows(2)
        .any(|w| w == ["--resource-limit", "no-file=4096"]));
    assert!(args
        .windows(2)
        .any(|w| w == ["--resource-limit", "fsize=536870912"]));
    assert!(!args.iter().any(|a| a == "--new-pid-ns"));
    assert!(!args.iter().any(|a| a.contains("no-seccomp")));
    let sep = args.iter().position(|a| a == "--").unwrap();
    assert_eq!(&args[sep + 1..], extra.as_slice());

    // Passing `--no-seccomp` must be rejected.
    let bad = vec!["--no-seccomp".to_string()];
    assert!(root
        .build_jailer_command(Path::new(DEFAULT_FIRECRACKER_BIN), &bad)
        .is_err());

    // Default chroot base dir keeps socket path below the 108-byte `sun_path` limit.
    let typical_gen = generation_jail_id("0196abc123456789", 1);
    let typical_vsock = Path::new(DEFAULT_JAILER_CHROOT_BASE_DIR)
        .join("firecracker")
        .join(&typical_gen)
        .join("root")
        .join("vsock.sock");
    assert!(
        typical_vsock.as_os_str().len() < 96,
        "default host vsock path {} must stay below 108-byte sun_path limit",
        typical_vsock.display()
    );
}

#[test]
fn jail_id_sanitization_and_path_mapping() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = FirecrackerJailerConfig {
        chroot_base_dir: tmp.path().to_path_buf(),
        ..Default::default()
    };
    let root = JailedSandboxRoot::new(
        cfg,
        Path::new("/usr/local/bin/firecracker"),
        "sb_test:with/invalid.chars!",
    )
    .unwrap();

    assert!(root
        .jail_id()
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-'));
    assert!(root.jail_id().len() <= MAX_JAIL_ID_LEN);
    assert_eq!(sanitize_jail_id("valid-ID-123"), "valid-ID-123");

    assert_eq!(
        root.jail_path_for("layers/pmem0.erofs").unwrap(),
        PathBuf::from("/layers/pmem0.erofs")
    );
    assert_eq!(
        root.jail_path_for("/layers/pmem0.erofs").unwrap(),
        PathBuf::from("/layers/pmem0.erofs")
    );
    assert_eq!(
        root.host_path_for("/layers/pmem0.erofs").unwrap(),
        root.root_dir().join("layers/pmem0.erofs")
    );

    assert!(root.host_path_for("../escape").is_err());
    assert!(root.jail_path_for("/layers/../../etc/passwd").is_err());
}

#[test]
fn staging_same_fs_hardlink_and_cross_fs_bind_mount_cleanup() {
    assert!(
        is_effective_root(),
        "staging bind-mount test expects root privileges on this host"
    );

    let unique = format!("sb-jailer-stage-{}", std::process::id());
    let ext4_base = common::writable_var_tmp_or_temp_dir().join(&unique);
    let _ext4_guard = TempDirGuard(ext4_base.clone());
    fs::create_dir_all(&ext4_base).unwrap();

    let tmpfs_src_dir = tempfile::tempdir_in("/tmp").unwrap();

    // Same-FS read-only file.
    let same_fs_ro = ext4_base.join("shared-layer.erofs");
    fs::write(&same_fs_ro, b"SHARED_EROFS_LAYER_DATA").unwrap();
    fs::set_permissions(&same_fs_ro, fs::Permissions::from_mode(0o644)).unwrap();
    let same_fs_meta_before = fs::metadata(&same_fs_ro).unwrap();

    // Cross-FS read-only file.
    let cross_fs_ro = tmpfs_src_dir.path().join("cross-initrd.cpio");
    fs::write(&cross_fs_ro, b"CROSS_FS_READONLY_INITRD").unwrap();
    fs::set_permissions(&cross_fs_ro, fs::Permissions::from_mode(0o600)).unwrap();

    // Cross-FS writable disk.
    let cross_fs_rw = tmpfs_src_dir.path().join("rwdisk.ext4");
    fs::write(&cross_fs_rw, b"INITIAL_RW_DISK").unwrap();

    let chroot_base = ext4_base.join("jails");
    let cfg = FirecrackerJailerConfig {
        mode: JailerMode::Required,
        jailer_bin: host_jailer_path(),
        chroot_base_dir: chroot_base.clone(),
        uid: DEFAULT_JAILER_UID,
        gid: DEFAULT_JAILER_GID,
        ..Default::default()
    };

    let jail =
        JailedSandboxRoot::for_generation(cfg, Path::new(DEFAULT_FIRECRACKER_BIN), "stage-test", 1)
            .unwrap();
    let jail_dir_path = jail.jail_dir().to_path_buf();
    let jail_dir_str = jail_dir_path.to_string_lossy().into_owned();

    // Same-FS read-only staging hardlinks the host inode without changing host file ownership.
    let staged_same = jail
        .stage_readonly_file(&same_fs_ro, "layers/pmem0.erofs")
        .unwrap();
    assert_eq!(staged_same.method, StagingMethod::HardLink);
    assert_eq!(staged_same.jail_path, PathBuf::from("/layers/pmem0.erofs"));
    let staged_same_meta = fs::metadata(&staged_same.host_path).unwrap();
    assert_eq!(staged_same_meta.dev(), same_fs_meta_before.dev());
    assert_eq!(staged_same_meta.ino(), same_fs_meta_before.ino());
    assert_eq!(
        fs::metadata(&same_fs_ro).unwrap().uid(),
        0,
        "shared readonly host file must not be chowned"
    );

    let cross_dev_differs =
        fs::metadata(&cross_fs_ro).unwrap().dev() != fs::metadata(jail.root_dir()).unwrap().dev();
    let staged_cross_ro = jail
        .stage_readonly_file(&cross_fs_ro, "initrd.cpio")
        .unwrap();
    assert_eq!(staged_cross_ro.jail_path, PathBuf::from("/initrd.cpio"));
    assert_eq!(
        fs::read(&staged_cross_ro.host_path).unwrap(),
        b"CROSS_FS_READONLY_INITRD"
    );
    if cross_dev_differs {
        assert_eq!(staged_cross_ro.method, StagingMethod::BindMountReadOnly);
        assert_eq!(jail.bind_mount_count(), 1);
        assert!(
            mountinfo_contains(&staged_cross_ro.host_path.to_string_lossy()),
            "RO bind mount must appear in /proc/self/mountinfo"
        );
        let write_err = fs::OpenOptions::new()
            .write(true)
            .open(&staged_cross_ro.host_path)
            .expect_err("writing to RO bind-mounted file must fail");
        assert_eq!(write_err.raw_os_error(), Some(libc::EROFS));
    }

    if !common::can_chown_to_uid_gid(DEFAULT_JAILER_UID, DEFAULT_JAILER_GID) {
        drop(jail);
        assert!(
            !jail_dir_path.exists(),
            "jail dir {} must be removed on Drop",
            jail_dir_path.display()
        );
        assert!(
            !mountinfo_contains(&jail_dir_str),
            "no mounts referencing {} may remain in /proc/self/mountinfo after Drop",
            jail_dir_str
        );
        eprintln!(
            "skipping chown({}:{}) writable/snapshot staging checks: UID/GID unmapped in active userns",
            DEFAULT_JAILER_UID, DEFAULT_JAILER_GID
        );
        return;
    }

    // Cross-FS writable file is chowned to `uid:gid` (0660) and propagates writes back to host.
    let staged_rw = jail
        .stage_writable_file(&cross_fs_rw, "disks/rwdisk.ext4")
        .unwrap();
    assert_eq!(staged_rw.jail_path, PathBuf::from("/disks/rwdisk.ext4"));
    if cross_dev_differs {
        assert_eq!(staged_rw.method, StagingMethod::BindMountReadWrite);
        assert_eq!(jail.bind_mount_count(), 2);
    }
    let rw_meta = fs::metadata(&cross_fs_rw).unwrap();
    assert_eq!(rw_meta.uid(), DEFAULT_JAILER_UID);
    assert_eq!(rw_meta.gid(), DEFAULT_JAILER_GID);
    assert_eq!(rw_meta.mode() & 0o777, 0o660);
    fs::write(&staged_rw.host_path, b"MUTATED_BY_JAIL").unwrap();
    assert_eq!(fs::read(&cross_fs_rw).unwrap(), b"MUTATED_BY_JAIL");

    let (snap_host_dir, snap_jail_dir) = jail.prepare_snapshot_dir("snapshots").unwrap();
    assert_eq!(snap_jail_dir, PathBuf::from("/snapshots"));
    let snap_meta = fs::metadata(&snap_host_dir).unwrap();
    assert_eq!(snap_meta.uid(), DEFAULT_JAILER_UID);
    assert_eq!(snap_meta.gid(), DEFAULT_JAILER_GID);
    assert_eq!(snap_meta.mode() & 0o777, 0o755);

    let (uffd_host, uffd_jail) = jail.prepare_uffd_socket("uffd.sock").unwrap();
    assert_eq!(uffd_jail, PathBuf::from("/uffd.sock"));
    let listener = UnixListener::bind(&uffd_host).unwrap();
    jail.chown_socket_for_jail(&uffd_host).unwrap();
    let uffd_meta = fs::metadata(&uffd_host).unwrap();
    assert_eq!(uffd_meta.uid(), DEFAULT_JAILER_UID);
    assert_eq!(uffd_meta.gid(), DEFAULT_JAILER_GID);
    assert_eq!(uffd_meta.mode() & 0o777, 0o660);
    drop(listener);

    drop(jail);
    assert!(
        !jail_dir_path.exists(),
        "jail directory {} must be removed on Drop",
        jail_dir_path.display()
    );
    assert!(
        !mountinfo_contains(&jail_dir_str),
        "no mounts referencing {} may remain in /proc/self/mountinfo after Drop",
        jail_dir_str
    );

    // Crash recovery: simulate a leaked cross-FS bind mount left in an existing `jail_dir`
    // and verify recreating `JailedSandboxRoot` with the same `jail_id` unmounts and cleans it.
    if cross_dev_differs {
        let crash_cfg = FirecrackerJailerConfig {
            mode: JailerMode::Required,
            jailer_bin: host_jailer_path(),
            chroot_base_dir: chroot_base.clone(),
            uid: DEFAULT_JAILER_UID,
            gid: DEFAULT_JAILER_GID,
            ..Default::default()
        };
        let leaked = JailedSandboxRoot::new(
            crash_cfg.clone(),
            Path::new(DEFAULT_FIRECRACKER_BIN),
            "crash-recovery-id",
        )
        .unwrap();
        let leaked_dir = leaked.jail_dir().to_path_buf();
        let leaked_dir_str = leaked_dir.to_string_lossy().into_owned();
        let leaked_staged = leaked
            .stage_readonly_file(&cross_fs_ro, "layers/stale.erofs")
            .unwrap();
        assert_eq!(leaked_staged.method, StagingMethod::BindMountReadOnly);
        assert!(mountinfo_contains(
            &leaked_staged.host_path.to_string_lossy()
        ));

        std::mem::forget(leaked);
        assert!(mountinfo_contains(&leaked_dir_str));

        let recovered = JailedSandboxRoot::new(
            crash_cfg,
            Path::new(DEFAULT_FIRECRACKER_BIN),
            "crash-recovery-id",
        )
        .expect("crash-recovery JailedSandboxRoot::new must unmount stale bind mounts");
        assert!(
            !mountinfo_contains(&leaked_dir_str),
            "stale bind mounts under {} must be unmounted during recovery",
            leaked_dir_str
        );
        assert!(recovered.root_dir().is_dir());
        drop(recovered);
        assert!(!leaked_dir.exists());
    }
}

#[test]
fn tap_device_setup_with_owner_and_ioctl_set_owner() {
    assert!(
        is_effective_root(),
        "TAP ownership test expects root privileges on this host"
    );
    assert!(Path::new("/dev/net/tun").exists());

    let reg = ServiceEndpointRegistry::empty();
    let rules = BTreeMap::new();

    let tap_owned = SandboxTapLink::setup_with_owner(
        &rules,
        &[],
        &reg,
        &[],
        Some(DEFAULT_JAILER_UID),
        Some(DEFAULT_JAILER_GID),
    )
    .expect("setup_with_owner");
    let if_owned = tap_owned.host_ifname.clone();
    {
        let _guard = TapGuard(Some(tap_owned.clone()));
        let (uid, gid) = tap_owned.owner_uid_gid().expect("read sysfs owner/group");
        assert_eq!(uid, Some(DEFAULT_JAILER_UID));
        assert_eq!(gid, Some(DEFAULT_JAILER_GID));
    }
    assert!(
        !Path::new(&format!("/sys/class/net/{if_owned}")).exists(),
        "TAP {if_owned} must be deleted on teardown"
    );

    let tap_compat = SandboxTapLink::setup(&rules, &[], &reg, &[]).expect("setup compat");
    let if_compat = tap_compat.host_ifname.clone();
    {
        let _guard = TapGuard(Some(tap_compat.clone()));
        let (uid_before, gid_before) = tap_compat.owner_uid_gid().expect("read owner before");
        assert_eq!(uid_before, None);
        assert_eq!(gid_before, None);

        tap_compat
            .set_owner(Some(DEFAULT_JAILER_UID), Some(DEFAULT_JAILER_GID))
            .expect("TUNSETOWNER/TUNSETGROUP ioctl");
        let (uid_after, gid_after) = tap_compat.owner_uid_gid().expect("read owner after");
        assert_eq!(uid_after, Some(DEFAULT_JAILER_UID));
        assert_eq!(gid_after, Some(DEFAULT_JAILER_GID));
    }
    assert!(
        !Path::new(&format!("/sys/class/net/{if_compat}")).exists(),
        "TAP {if_compat} must be deleted on teardown"
    );
}
