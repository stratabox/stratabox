use super::orphans::{is_path_referenced_by_live_firecracker, parse_firecracker_cmdline_refs};
use super::*;
use crate::fs_atomic::test_elf::{
    write_synthetic_dynamic_elf64 as write_synthetic_dynamic_elf,
    write_synthetic_static_elf64 as write_synthetic_static_elf,
};
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn parse_kernel_versions_and_cgroup_v2_checks() {
    assert_eq!(parse_kernel_major_minor("7.0.0-44-generic"), Some((7, 0)));
    assert_eq!(parse_kernel_major_minor("6.12.1-arch1"), Some((6, 12)));
    assert_eq!(parse_kernel_major_minor("5.15.0-91-generic"), Some((5, 15)));
    assert_eq!(parse_kernel_major_minor("unknown"), None);

    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("cgroup.controllers");
    let (st, _, fix) = check_kernel_and_cgroup_in("7.0.0-44-generic", &missing);
    assert_eq!(st, CheckStatus::Fail);
    assert!(fix.is_some());

    fs::write(&missing, "cpu io\n").unwrap();
    let (st, msg, _) = check_kernel_and_cgroup_in("7.0.0-44-generic", &missing);
    assert_eq!(st, CheckStatus::Fail);
    assert!(msg.contains("memory"));

    fs::write(&missing, "cpuset cpu io memory pids\n").unwrap();
    let (st, _, fix) = check_kernel_and_cgroup_in("7.0.0-44-generic", &missing);
    assert_eq!(st, CheckStatus::Pass);
    assert!(fix.is_none());

    let (st, _, fix) = check_kernel_and_cgroup_in("5.15.0-91-generic", &missing);
    assert_eq!(st, CheckStatus::Warn);
    assert!(fix.is_some());
}

#[test]
fn agent_elf_check_distinguishes_static_dynamic_and_missing() {
    let tmp = TempDir::new().unwrap();
    let static_path = tmp.path().join("agent-static");
    let dyn_path = tmp.path().join("agent-dynamic");
    write_synthetic_static_elf(&static_path);
    write_synthetic_dynamic_elf(&dyn_path);

    let (st_ok, msg_ok, fix_ok) = check_agent_binary_at(Some(&static_path));
    assert_eq!(st_ok, CheckStatus::Pass);
    assert!(msg_ok.contains("static ELF"));
    assert!(fix_ok.is_none());

    let (st_dyn, msg_dyn, fix_dyn) = check_agent_binary_at(Some(&dyn_path));
    assert_eq!(st_dyn, CheckStatus::Warn);
    assert!(msg_dyn.contains("NOT statically linked"));
    assert!(fix_dyn.as_deref().unwrap().contains("make build-agent"));

    let (st_miss, _, fix_miss) = check_agent_binary_at(None);
    assert_eq!(st_miss, CheckStatus::Fail);
    assert!(fix_miss.as_deref().unwrap().contains("make build-agent"));
}

#[test]
fn guest_module_vermagic_audit_passes_and_detects_mismatches() {
    let ko = |rel: &str| format!("\0vermagic={rel} SMP preempt mod_unload \0").into_bytes();
    let all_good = vec![
        ("vsock.ko".to_string(), ko("7.0.0-43-generic")),
        ("erofs.ko".to_string(), ko("7.0.0-43-generic")),
        ("overlay.ko".to_string(), ko("7.0.0-43-generic")),
        ("virtio_pmem.ko".to_string(), ko("7.0.0-43-generic")),
    ];
    let audit = evaluate_guest_modules("7.0.0-43-generic", &all_good);
    assert!(audit.is_ok());
    assert_eq!(
        audit.found_families,
        vec!["vsock", "erofs", "overlay", "pmem"]
    );

    let bad = vec![
        ("vsock.ko".to_string(), ko("7.0.0-44-generic")),
        ("erofs.ko".to_string(), ko("7.0.0-43-generic")),
        ("overlay.ko".to_string(), ko("7.0.0-43-generic")),
    ];
    let audit_bad = evaluate_guest_modules("7.0.0-43-generic", &bad);
    assert!(!audit_bad.is_ok());
    assert_eq!(audit_bad.missing_families, vec!["pmem"]);
    assert_eq!(audit_bad.vermagic_mismatches.len(), 1);
    assert!(audit_bad.vermagic_mismatches[0].contains("7.0.0-44-generic"));
}

#[test]
fn guest_builtin_driver_audit_passes_without_ko_and_rejects_stale_vermagic() {
    use super::vm_probes::{
        detect_builtin_guest_driver_families, evaluate_guest_modules_with_builtins,
    };

    let tmp = TempDir::new().unwrap();

    // 1. Kernel image with all 4 core drivers compiled built-in (=y) and zero .ko modules.
    let builtin_kernel = tmp.path().join("vmlinux-builtin");
    fs::write(
        &builtin_kernel,
        b"Linux version 7.0.0-stratabox-microvm\0virtio_vsock\0erofs\0overlayfs\0virtio_pmem\0",
    )
    .unwrap();
    let detected = detect_builtin_guest_driver_families(&builtin_kernel);
    assert_eq!(detected, vec!["vsock", "erofs", "overlay", "pmem"]);
    let audit_builtin =
        evaluate_guest_modules_with_builtins("7.0.0-stratabox-microvm", &[], &detected);
    assert!(audit_builtin.is_ok());
    assert_eq!(
        audit_builtin.found_families,
        vec!["vsock", "erofs", "overlay", "pmem"]
    );
    assert!(audit_builtin.missing_families.is_empty());

    // 2. Sibling modules.txt `builtin=` manifest is also recognized when scanning a kernel path.
    let manifest_dir = tmp.path().join("manifest_kernel");
    fs::create_dir_all(&manifest_dir).unwrap();
    let manifest_kernel = manifest_dir.join("vmlinux");
    fs::write(&manifest_kernel, b"Linux version 7.0.0-stratabox-microvm\0").unwrap();
    fs::write(
        manifest_dir.join("modules.txt"),
        "# kernel_release=7.0.0-stratabox-microvm\n# builtin=vsock,erofs,overlay,pmem,dax,damon\n",
    )
    .unwrap();
    assert_eq!(
        detect_builtin_guest_driver_families(&manifest_kernel),
        vec!["vsock", "erofs", "overlay", "pmem"]
    );

    // 3. Modular kernel with neither built-in markers nor .ko files still reports all 4 missing.
    let modular_dir = tmp.path().join("modular_kernel");
    fs::create_dir_all(&modular_dir).unwrap();
    let modular_kernel = modular_dir.join("vmlinux");
    fs::write(&modular_kernel, b"Linux version 7.0.0-43-generic\0").unwrap();
    let modular_builtins = detect_builtin_guest_driver_families(&modular_kernel);
    assert!(modular_builtins.is_empty());
    let audit_missing =
        evaluate_guest_modules_with_builtins("7.0.0-43-generic", &[], &modular_builtins);
    assert!(!audit_missing.is_ok());
    assert_eq!(
        audit_missing.missing_families,
        vec!["vsock", "erofs", "overlay", "pmem"]
    );

    // 4. Stale mismatched .ko files are still flagged even if drivers are built-in.
    let stale_ko = vec![(
        "vsock.ko".to_string(),
        b"\0vermagic=7.0.0-43-generic SMP preempt mod_unload \0".to_vec(),
    )];
    let audit_stale =
        evaluate_guest_modules_with_builtins("7.0.0-stratabox-microvm", &stale_ko, &detected);
    assert!(!audit_stale.is_ok());
    assert_eq!(audit_stale.vermagic_mismatches.len(), 1);
}

#[test]
fn orphan_resource_check_and_report_rendering_exit_codes() {
    let tmp = TempDir::new().unwrap();
    let var_tmp = tmp.path().join("var_tmp");
    let jailer = tmp.path().join("jailer_fc");
    let cgroup = tmp.path().join("cgroup");
    fs::create_dir_all(&var_tmp).unwrap();
    fs::create_dir_all(&jailer).unwrap();
    fs::create_dir_all(&cgroup).unwrap();

    let (st_clean, msg_clean, _) = check_orphan_resources_in(&var_tmp, &jailer, &cgroup);
    assert_eq!(st_clean, CheckStatus::Pass);
    assert!(msg_clean.contains("fc-workdir=0"), "message: {msg_clean}");

    fs::create_dir_all(var_tmp.join("stratabox-storage-ext4-abc")).unwrap();
    fs::create_dir_all(var_tmp.join("stratabox-fc-dead0001")).unwrap();
    fs::create_dir_all(jailer.join("vm-123")).unwrap();
    fs::create_dir_all(cgroup.join("stratabox-edge-01-dead")).unwrap();
    fs::create_dir_all(cgroup.join("system.slice")).unwrap();

    let (st_dirty, msg, fix) = check_orphan_resources_in(&var_tmp, &jailer, &cgroup);
    assert_eq!(st_dirty, CheckStatus::Warn);
    assert!(msg.contains("storage-ext4=1"), "message: {msg}");
    assert!(msg.contains("fc-workdir=1"), "message: {msg}");
    assert!(msg.contains("jailer=1"), "message: {msg}");
    assert!(msg.contains("cgroups=1"), "message: {msg}");
    assert_eq!(fix.as_deref(), Some("make clean-orphans"));

    let report_warn = DoctorReport::from_checks(
        vec![
            DoctorCheck {
                name: "a".into(),
                status: CheckStatus::Pass,
                message: "all good".into(),
                fix_command: None,
                duration_ms: 1,
            },
            DoctorCheck {
                name: "b".into(),
                status: CheckStatus::Warn,
                message: "optional missing".into(),
                fix_command: Some("sudo modprobe foo".into()),
                duration_ms: 2,
            },
        ],
        Duration::from_millis(5),
    );
    assert!(report_warn.ok);
    assert_eq!(report_warn.exit_code(), 0);
    let rendered = render_doctor_report(&report_warn);
    assert!(rendered.contains("[PASS]"));
    assert!(rendered.contains("[WARN]"));
    assert!(rendered.contains("fix: sudo modprobe foo"));
    assert!(
        !rendered.contains('\x1b'),
        "doctor output must be color-free"
    );

    let report_fail = DoctorReport::from_checks(
        vec![DoctorCheck {
            name: "c".into(),
            status: CheckStatus::Fail,
            message: "broken".into(),
            fix_command: Some("make build-agent".into()),
            duration_ms: 1,
        }],
        Duration::from_millis(2),
    );
    assert!(!report_fail.ok);
    assert_eq!(report_fail.exit_code(), 1);
}

#[test]
fn orphan_resource_check_ignores_live_flocked_cluster_resources() {
    use nix::libc;
    use std::os::unix::io::AsRawFd;
    use stratabox_storage::{CgroupOwnerLock, FALLBACK_OWNER_LOCK_FILE};

    let tmp = TempDir::new().unwrap();
    let var_tmp = tmp.path().join("var_tmp");
    let tmp_dir = tmp.path().join("tmp");
    let jailer = tmp.path().join("jailer_fc");
    let cgroup = tmp.path().join("cgroup");
    let cg_locks = tmp.path().join("cg_locks");
    for d in [&var_tmp, &tmp_dir, &jailer, &cgroup, &cg_locks] {
        fs::create_dir_all(d).unwrap();
    }

    let live_ext4 = var_tmp.join("stratabox-storage-ext4-live1");
    fs::create_dir_all(&live_ext4).unwrap();
    let ext4_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(live_ext4.join(FALLBACK_OWNER_LOCK_FILE))
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(ext4_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );

    let live_fncall = tmp_dir.join("stratabox-fncall-pool-live2");
    fs::create_dir_all(&live_fncall).unwrap();
    let fncall_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(live_fncall.join(FALLBACK_OWNER_LOCK_FILE))
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(fncall_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );

    let live_fc = tmp_dir.join("stratabox-fc-live3");
    fs::create_dir_all(&live_fc).unwrap();
    let fc_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(live_fc.join(FALLBACK_OWNER_LOCK_FILE))
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(fc_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );

    let live_cg_name = "stratabox-edge-01-live4";
    let live_cg = cgroup.join(live_cg_name);
    fs::create_dir_all(&live_cg).unwrap();
    fs::write(live_cg.join("cgroup.procs"), "").unwrap();
    fs::write(live_cg.join("cgroup.events"), "populated 0\n").unwrap();
    let cg_lock = CgroupOwnerLock::try_acquire_in(&cg_locks, live_cg_name)
        .unwrap()
        .expect("acquire cgroup lock");

    let (st_live, msg_live, fix_live) =
        check_orphan_resources_with_locks_in(&var_tmp, &tmp_dir, &jailer, &cgroup, &cg_locks);
    assert_eq!(st_live, CheckStatus::Pass, "unexpected message: {msg_live}");
    assert!(msg_live.contains("0 orphans"), "message: {msg_live}");
    assert!(
        msg_live.contains("4 active live cluster entries ignored"),
        "message: {msg_live}"
    );
    assert!(msg_live.contains("fc-workdir=1"), "message: {msg_live}");
    assert!(fix_live.is_none());

    // Explicit `LOCK_UN` prevents concurrent test `fork()`s before `execve()` from keeping the
    // shared kernel `struct file` `flock` lease alive across `close()`.
    unsafe {
        let _ = libc::flock(ext4_lock.as_raw_fd(), libc::LOCK_UN);
        let _ = libc::flock(fncall_lock.as_raw_fd(), libc::LOCK_UN);
        let _ = libc::flock(fc_lock.as_raw_fd(), libc::LOCK_UN);
    }
    drop(ext4_lock);
    drop(fncall_lock);
    drop(fc_lock);
    drop(cg_lock);

    let (st_dead, msg_dead, fix_dead) =
        check_orphan_resources_with_locks_in(&var_tmp, &tmp_dir, &jailer, &cgroup, &cg_locks);
    assert_eq!(st_dead, CheckStatus::Warn, "unexpected message: {msg_dead}");
    assert!(msg_dead.contains("storage-ext4=1"), "message: {msg_dead}");
    assert!(msg_dead.contains("fncall-pool=1"), "message: {msg_dead}");
    assert!(msg_dead.contains("fc-workdir=1"), "message: {msg_dead}");
    assert!(msg_dead.contains("cgroups=1"), "message: {msg_dead}");
    assert_eq!(fix_dead.as_deref(), Some("make clean-orphans"));
}

#[test]
fn orphan_resource_check_fc_workdir_locked_live_vs_unlocked_orphan_and_cmdline_refs() {
    use nix::libc;
    use std::os::unix::io::AsRawFd;
    use stratabox_storage::FALLBACK_OWNER_LOCK_FILE;

    let tmp = TempDir::new().unwrap();
    let var_tmp = tmp.path().join("var_tmp");
    let tmp_dir = tmp.path().join("tmp");
    let jailer = tmp.path().join("jailer_fc");
    let cgroup = tmp.path().join("cgroup");
    let cg_locks = tmp.path().join("cg_locks");
    for d in [&var_tmp, &tmp_dir, &jailer, &cgroup, &cg_locks] {
        fs::create_dir_all(d).unwrap();
    }

    let live_fc = tmp_dir.join("stratabox-fc-active01");
    fs::create_dir_all(&live_fc).unwrap();
    let live_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(live_fc.join(FALLBACK_OWNER_LOCK_FILE))
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(live_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );

    let (st_pass, msg_pass, fix_pass) =
        check_orphan_resources_with_locks_in(&var_tmp, &tmp_dir, &jailer, &cgroup, &cg_locks);
    assert_eq!(st_pass, CheckStatus::Pass, "message: {msg_pass}");
    assert!(msg_pass.contains("0 orphans"), "message: {msg_pass}");
    assert!(msg_pass.contains("fc-workdir=1"), "message: {msg_pass}");
    assert!(fix_pass.is_none());

    let dead_locked_fc = tmp_dir.join("stratabox-fc-dead02");
    fs::create_dir_all(&dead_locked_fc).unwrap();
    fs::write(dead_locked_fc.join(FALLBACK_OWNER_LOCK_FILE), "pid=99999\n").unwrap();

    let dead_legacy_fc = tmp_dir.join("stratabox-fc-legacy03");
    fs::create_dir_all(&dead_legacy_fc).unwrap();
    fs::write(dead_legacy_fc.join("api.sock"), b"").unwrap();

    let (st_warn, msg_warn, fix_warn) =
        check_orphan_resources_with_locks_in(&var_tmp, &tmp_dir, &jailer, &cgroup, &cg_locks);
    assert_eq!(st_warn, CheckStatus::Warn, "message: {msg_warn}");
    assert!(msg_warn.contains("fc-workdir=2"), "message: {msg_warn}");
    assert!(
        msg_warn.contains("1 active live entries ignored"),
        "message: {msg_warn}"
    );
    assert_eq!(fix_warn.as_deref(), Some("make clean-orphans"));

    let (ids_fc, paths_fc) = parse_firecracker_cmdline_refs(
        b"/usr/local/bin/firecracker\0--api-sock\0/tmp/stratabox-fc-abc/api.sock\0--config-file=/var/tmp/fc.json\0",
    );
    assert!(ids_fc.is_empty());
    assert!(is_path_referenced_by_live_firecracker(
        Path::new("/tmp/stratabox-fc-abc"),
        &paths_fc
    ));
    assert!(!is_path_referenced_by_live_firecracker(
        Path::new("/tmp/stratabox-fc-abc123"),
        &paths_fc
    ));

    let (_, paths_eq) = parse_firecracker_cmdline_refs(
        b"firecracker\0--api-sock=/tmp/stratabox-fc-eq01/api.sock\0",
    );
    assert!(is_path_referenced_by_live_firecracker(
        Path::new("/tmp/stratabox-fc-eq01"),
        &paths_eq
    ));

    let (ids_jailer, paths_jailer) = parse_firecracker_cmdline_refs(
        b"/opt/stratabox/var/firecracker/jailer\0--id\0vm-42\0--exec-file\0/usr/local/bin/firecracker\0",
    );
    assert_eq!(ids_jailer, vec!["vm-42".to_string()]);
    assert!(paths_jailer.is_empty());

    let (ids_other, paths_other) =
        parse_firecracker_cmdline_refs(b"/bin/bash\0-c\0ls /tmp/stratabox-fc-abc\0");
    assert!(ids_other.is_empty());
    assert!(paths_other.is_empty());

    unsafe {
        let _ = libc::flock(live_lock.as_raw_fd(), libc::LOCK_UN);
    }
    drop(live_lock);
}

#[test]
fn mkfs_erofs_probe_handles_version_help_fallback_and_failure() {
    use super::probes::check_mkfs_erofs_at;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let write_script = |name: &str, body: &str| {
        let p = tmp.path().join(name);
        fs::write(&p, body).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
        p
    };

    // 1. Standard erofs-utils supporting `--version`.
    let supports_version = write_script(
        "mkfs-erofs-version",
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"mkfs.erofs 1.8.2\"\n  exit 0\nfi\nexit 1\n",
    );
    let (st, msg, fix) = check_mkfs_erofs_at(&supports_version);
    assert_eq!(st, CheckStatus::Pass, "message: {msg}");
    assert!(msg.contains("mkfs.erofs 1.8.2"), "message: {msg}");
    assert!(fix.is_none());

    // 2. Ubuntu 24.04 erofs-utils 1.7.x: rejects `--version`, succeeds on `--help`.
    let help_only = write_script(
        "mkfs-erofs-help-only",
        "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then\n  echo \"mkfs.erofs 1.7.1\"\n  echo \"Usage: mkfs.erofs [OPTIONS] FILE DIRECTORY\"\n  exit 0\nfi\necho \"mkfs.erofs: unrecognized option '$1'\" >&2\nexit 1\n",
    );
    let (st, msg, fix) = check_mkfs_erofs_at(&help_only);
    assert_eq!(st, CheckStatus::Pass, "message: {msg}");
    assert!(msg.contains("mkfs.erofs 1.7.1"), "message: {msg}");
    assert!(fix.is_none());

    // 3. Broken binary failing both `--version` and `--help`.
    let always_fail = write_script(
        "mkfs-erofs-broken",
        "#!/bin/sh\necho \"broken erofs binary\" >&2\nexit 2\n",
    );
    let (st, msg, fix) = check_mkfs_erofs_at(&always_fail);
    assert_eq!(st, CheckStatus::Fail, "message: {msg}");
    assert!(msg.contains("--version/--help"), "message: {msg}");
    assert!(msg.contains("broken erofs binary"), "message: {msg}");
    assert!(fix.as_deref().unwrap().contains("erofs-utils"));

    // 4. Non-existent binary path.
    let missing = tmp.path().join("does-not-exist-mkfs.erofs");
    let (st, msg, fix) = check_mkfs_erofs_at(&missing);
    assert_eq!(st, CheckStatus::Fail, "message: {msg}");
    assert!(msg.contains("failed executing"), "message: {msg}");
    assert!(fix.as_deref().unwrap().contains("erofs-utils"));
}
