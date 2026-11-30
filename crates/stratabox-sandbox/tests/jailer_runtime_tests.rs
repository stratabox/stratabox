//! Live Firecracker v1.18.0 `jailer` boot, `pmem` EROFS staging, TAP ownership, `vsock` RPC,
//! and multi-generation snapshot create/restore integration tests.

mod common;

use common::jailer_helpers::{
    fc_api_request, host_jailer_path, host_vmlinux_path, locate_agent_binary, vsock_exec,
    wait_for_socket, wait_for_vsock_ping, ChildGuard, TapGuard, TempDirGuard,
};
use common::mountinfo_contains;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use stratabox_sandbox::firecracker::{DEFAULT_FIRECRACKER_BIN, FIRECRACKER_GUEST_CID};
use stratabox_sandbox::jailer::{
    inspect_process_jail_security, is_effective_root, FirecrackerJailerConfig, JailedSandboxRoot,
    JailerMode, StagingMethod, DEFAULT_JAILER_CHROOT_BASE_DIR, DEFAULT_JAILER_GID,
    DEFAULT_JAILER_UID,
};
use stratabox_sandbox::network::{SandboxTapLink, ServiceEndpointRegistry};
use stratabox_sandbox::vm::{build_vm_initrd_with_overlay, DEFAULT_GUEST_VSOCK_PORT};

#[tokio::test]
async fn real_firecracker_v1_18_jailed_boot_pmem_tap_vsock_snapshot_and_restore() {
    let jailer_bin_path = host_jailer_path();
    let vmlinux_path = host_vmlinux_path();
    if !is_effective_root()
        || !Path::new("/dev/kvm").exists()
        || !Path::new(DEFAULT_FIRECRACKER_BIN).is_file()
        || !jailer_bin_path.is_file()
        || !vmlinux_path.is_file()
    {
        eprintln!(
            "skipping live Firecracker jailer test: root/KVM/firecracker/jailer({})/vmlinux({}) unavailable",
            jailer_bin_path.display(),
            vmlinux_path.display()
        );
        return;
    }

    let Some(agent_bin) = locate_agent_binary() else {
        eprintln!("skipping live Firecracker jailer test: stratabox-agent binary unavailable");
        return;
    };

    let uid_tag = format!("fcj-{}", std::process::id());
    let host_ext4_work =
        common::writable_var_tmp_or_temp_dir().join(format!("stratabox-{uid_tag}"));
    let _ext4_guard = TempDirGuard(host_ext4_work.clone());
    fs::create_dir_all(&host_ext4_work).unwrap();

    let host_tmpfs_work = tempfile::tempdir_in("/tmp").unwrap();

    // Symlink `vmlinuz-7.0.0-43-generic -> vmlinux` so `build_vm_initrd_with_overlay`
    // resolves 7.0.0-43-generic guest kernel modules.
    let kernel_symlink = host_ext4_work.join("vmlinuz-7.0.0-43-generic");
    std::os::unix::fs::symlink(&vmlinux_path, &kernel_symlink).unwrap();

    // Build a read-only EROFS pmem layer image padded to 2 MiB DAX alignment.
    let erofs_src_dir = host_ext4_work.join("erofs-src");
    fs::create_dir_all(erofs_src_dir.join("etc")).unwrap();
    fs::write(
        erofs_src_dir.join("etc/jailer-pmem-marker.txt"),
        "JAILED_PMEM_EROFS_OK_2026\n",
    )
    .unwrap();
    let pmem_img_path = host_ext4_work.join("pmem0.erofs");
    let mkfs_out = StdCommand::new("mkfs.erofs")
        .args([
            pmem_img_path.to_str().unwrap(),
            erofs_src_dir.to_str().unwrap(),
        ])
        .output()
        .expect("invoke mkfs.erofs");
    assert!(
        mkfs_out.status.success(),
        "mkfs.erofs failed: {}",
        String::from_utf8_lossy(&mkfs_out.stderr)
    );
    let cur_len = fs::metadata(&pmem_img_path).unwrap().len();
    let align: u64 = 2 * 1024 * 1024;
    let aligned_len = cur_len.div_ceil(align).max(1) * align;
    fs::OpenOptions::new()
        .write(true)
        .open(&pmem_img_path)
        .unwrap()
        .set_len(aligned_len)
        .unwrap();
    fs::set_permissions(&pmem_img_path, fs::Permissions::from_mode(0o644)).unwrap();
    let pmem_host_meta = fs::metadata(&pmem_img_path).unwrap();

    // Provision TAP device owned by `nobody:nogroup` (65534:65534) for jailed Firecracker.
    let reg = ServiceEndpointRegistry::empty();
    let tap = SandboxTapLink::setup_with_owner(
        &BTreeMap::new(),
        &[],
        &reg,
        &[],
        Some(DEFAULT_JAILER_UID),
        Some(DEFAULT_JAILER_GID),
    )
    .expect("setup TAP with jailer UID/GID owner");
    let tap_ifname = tap.host_ifname.clone();
    let mut tap_guard = TapGuard(Some(tap.clone()));

    // Place guest initramfs on `/tmp` (tmpfs) to exercise cross-FS RO bind-mounting.
    let initrd_bytes = build_vm_initrd_with_overlay(
        &agent_bin,
        &kernel_symlink,
        &BTreeMap::new(),
        Some(&tap),
        &[],
    )
    .expect("build Firecracker initramfs");
    let host_initrd = host_tmpfs_work.path().join("fc-initramfs.cpio");
    fs::write(&host_initrd, &initrd_bytes).unwrap();

    let chroot_base = PathBuf::from(DEFAULT_JAILER_CHROOT_BASE_DIR);
    let jail_cfg = FirecrackerJailerConfig {
        mode: JailerMode::Required,
        jailer_bin: jailer_bin_path,
        chroot_base_dir: chroot_base.clone(),
        uid: DEFAULT_JAILER_UID,
        gid: DEFAULT_JAILER_GID,
        new_pid_ns: false,
        resource_limit_nofile: 2048,
        resource_limit_fsize: None,
        cgroup_version: 2,
    };
    assert!(jail_cfg.should_use_jailer().unwrap());

    // Generation 1: cold-boot jailed Firecracker with vmlinux, initrd, pmem, TAP, and vsock.
    let jail1 = JailedSandboxRoot::for_generation(
        jail_cfg.clone(),
        Path::new(DEFAULT_FIRECRACKER_BIN),
        &uid_tag,
        1,
    )
    .expect("create Gen-1 JailedSandboxRoot");
    let jail1_dir = jail1.jail_dir().to_path_buf();
    let jail1_dir_str = jail1_dir.to_string_lossy().into_owned();

    let staged_kernel = jail1
        .stage_readonly_file(&kernel_symlink, "vmlinux")
        .expect("stage vmlinux");
    assert_eq!(staged_kernel.method, StagingMethod::HardLink);
    assert_eq!(
        fs::metadata(&vmlinux_path).unwrap().uid(),
        0,
        "shared host vmlinux must stay owned by root"
    );

    let staged_initrd = jail1
        .stage_readonly_file(&host_initrd, "initrd.cpio")
        .expect("stage initrd");
    if fs::metadata(&host_initrd).unwrap().dev() != fs::metadata(jail1.root_dir()).unwrap().dev() {
        assert_eq!(staged_initrd.method, StagingMethod::BindMountReadOnly);
    }

    let staged_pmem = jail1
        .stage_readonly_file(&pmem_img_path, "layers/pmem0.erofs")
        .expect("stage pmem EROFS layer");
    assert_eq!(staged_pmem.method, StagingMethod::HardLink);
    assert_eq!(
        fs::metadata(&staged_pmem.host_path).unwrap().ino(),
        pmem_host_meta.ino(),
        "pmem EROFS layer must share exact host inode for MAP_SHARED page cache"
    );

    let (snap1_host_dir, snap1_jail_dir) = jail1
        .prepare_snapshot_dir("snapshots")
        .expect("prepare Gen-1 snapshot dir");

    let api1_host = jail1.host_path_for("api.sock").unwrap();
    let vsock1_host = jail1.host_path_for("vsock.sock").unwrap();

    let boot_args = "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=0 nokaslr kho=off rdinit=/init stratabox.layers=1 stratabox.rw=0 stratabox.docker=0 stratabox.user=root stratabox.layer_devs=pmem0";
    let fc_config = json!({
        "boot-source": {
            "kernel_image_path": staged_kernel.jail_path,
            "initrd_path": staged_initrd.jail_path,
            "boot_args": boot_args
        },
        "machine-config": {
            "vcpu_count": 1,
            "mem_size_mib": 256,
            "smt": false,
            "track_dirty_pages": false
        },
        "drives": [],
        "pmem": [{
            "id": "pmem0",
            "path_on_host": staged_pmem.jail_path,
            "root_device": false,
            "read_only": true
        }],
        "network-interfaces": [{
            "iface_id": "eth0",
            "guest_mac": tap.guest_mac,
            "host_dev_name": tap.host_ifname
        }],
        "balloon": {
            "amount_mib": 0,
            "deflate_on_oom": true,
            "free_page_reporting": true,
            "free_page_hinting": false,
            "stats_polling_interval_s": 0
        },
        "vsock": {
            "guest_cid": FIRECRACKER_GUEST_CID,
            "uds_path": "/vsock.sock"
        }
    });
    let staged_cfg = jail1
        .write_readonly_file(
            "fc-config.json",
            &serde_json::to_vec_pretty(&fc_config).unwrap(),
        )
        .expect("write fc-config.json");

    let log1_path = host_ext4_work.join("fc1.log");
    let serial1_path = host_ext4_work.join("serial1.log");
    let mut cmd1 = jail1
        .build_jailer_command(
            Path::new(DEFAULT_FIRECRACKER_BIN),
            &[
                "--api-sock".to_string(),
                "/api.sock".to_string(),
                "--config-file".to_string(),
                staged_cfg.jail_path.to_string_lossy().into_owned(),
            ],
        )
        .expect("build Gen-1 jailer command");
    cmd1.stdin(Stdio::null())
        .stdout(Stdio::from(fs::File::create(&serial1_path).unwrap()))
        .stderr(Stdio::from(fs::File::create(&log1_path).unwrap()))
        .kill_on_drop(true);
    let child1 = cmd1.spawn().expect("spawn jailed Firecracker Gen-1");
    let fc1_pid = jail1.resolve_jailed_pid(child1.id().expect("Gen-1 child pid"));
    let mut child1_guard = ChildGuard(Some(child1));

    wait_for_vsock_ping(
        child1_guard.0.as_mut().unwrap(),
        &vsock1_host,
        DEFAULT_GUEST_VSOCK_PORT,
        20_000,
    )
    .await;

    // Verify privilege drop, zero capabilities, Seccomp=2, and pivot_root chroot isolation.
    let sec1 = inspect_process_jail_security(fc1_pid).expect("inspect Gen-1 security");
    assert!(
        sec1.has_uid_gid(DEFAULT_JAILER_UID, DEFAULT_JAILER_GID),
        "expected Uid=Gid=65534 on jailed Firecracker, got {sec1:?}"
    );
    assert!(sec1.is_non_root(), "jailed Firecracker must be non-root");
    assert!(
        sec1.has_zero_capabilities(),
        "jailed Firecracker must have CapEff=0, got {}",
        sec1.cap_eff_hex
    );
    assert_eq!(
        sec1.seccomp_mode, 2,
        "jailed Firecracker main VMM thread must enforce Seccomp=2, got {sec1:?}"
    );
    assert!(
        sec1.all_threads_seccomp_filter,
        "every jailed Firecracker thread must enforce Seccomp=2, got {:?}",
        sec1.threads
    );
    assert!(
        sec1.isolated_mount_ns && sec1.is_chroot_isolated(jail1.root_dir()),
        "jailed Firecracker must be chroot/pivot_root isolated to {}, got {sec1:?}",
        jail1.root_dir().display()
    );

    // Execute command inside guest over vsock: verify pmem EROFS layer, eth0 TAP, and write RAM state.
    let (rc1, out1, err1) = vsock_exec(
        &vsock1_host,
        DEFAULT_GUEST_VSOCK_PORT,
        "cat /etc/jailer-pmem-marker.txt && ip -o -4 addr show eth0 && echo JAILED_RAM_SURVIVED_88 > /tmp/jailed_ram.txt && cat /tmp/jailed_ram.txt",
    )
    .await;
    assert_eq!(
        rc1, 0,
        "Gen-1 guest exec failed: stdout={out1} stderr={err1}"
    );
    assert!(
        out1.contains("JAILED_PMEM_EROFS_OK_2026"),
        "expected pmem EROFS marker inside jailed guest, got: {out1}"
    );
    assert!(
        out1.contains(&tap.guest_ip.to_string()),
        "expected TAP guest IP {} on eth0 inside jailed guest, got: {out1}",
        tap.guest_ip
    );
    assert!(out1.contains("JAILED_RAM_SURVIVED_88"));

    // Pause and capture Full snapshot inside Jail 1 chroot.
    let (st_pause, body_pause) =
        fc_api_request(&api1_host, "PATCH", "/vm", &json!({ "state": "Paused" }))
            .await
            .expect("PATCH /vm Paused");
    assert!(
        (200..300).contains(&st_pause),
        "PATCH /vm Paused failed ({st_pause}): {body_pause}"
    );

    let snap1_jail_state = snap1_jail_dir.join("vm.snap");
    let snap1_jail_mem = snap1_jail_dir.join("vm.mem");
    let (st_snap, body_snap) = fc_api_request(
        &api1_host,
        "PUT",
        "/snapshot/create",
        &json!({
            "snapshot_type": "Full",
            "snapshot_path": snap1_jail_state,
            "mem_file_path": snap1_jail_mem,
            "sync_snapshot_files": false
        }),
    )
    .await
    .expect("PUT /snapshot/create");
    assert!(
        (200..300).contains(&st_snap),
        "PUT /snapshot/create failed ({st_snap}): {body_snap}"
    );

    let snap1_host_state = snap1_host_dir.join("vm.snap");
    let snap1_host_mem = snap1_host_dir.join("vm.mem");
    assert!(
        fs::metadata(&snap1_host_state)
            .map(|m| m.len())
            .unwrap_or(0)
            > 0,
        "snapshot state file must exist on host and be non-empty"
    );
    assert!(
        fs::metadata(&snap1_host_mem).map(|m| m.len()).unwrap_or(0) > 0,
        "snapshot memory file must exist on host and be non-empty"
    );

    let saved_snap = host_ext4_work.join("saved.snap");
    let saved_mem = host_ext4_work.join("saved.mem");
    fs::rename(&snap1_host_state, &saved_snap).expect("persist vm.snap");
    fs::rename(&snap1_host_mem, &saved_mem).expect("persist vm.mem");

    // Terminate Gen-1 jailed Firecracker and remove Gen-1 jail directory.
    child1_guard.kill_and_wait().await;
    assert!(
        !Path::new(&format!("/proc/{fc1_pid}")).exists(),
        "Gen-1 Firecracker pid {fc1_pid} must be terminated"
    );
    drop(jail1);
    assert!(
        !jail1_dir.exists(),
        "Gen-1 jail dir {} must be removed",
        jail1_dir.display()
    );
    assert!(
        !mountinfo_contains(&jail1_dir_str),
        "Gen-1 bind mounts must be completely unmounted"
    );

    // Generation 2: restore snapshot into a fresh jailed Firecracker instance.
    let jail2 = JailedSandboxRoot::for_generation(
        jail_cfg,
        Path::new(DEFAULT_FIRECRACKER_BIN),
        &uid_tag,
        2,
    )
    .expect("create Gen-2 JailedSandboxRoot");
    let jail2_dir = jail2.jail_dir().to_path_buf();
    let jail2_dir_str = jail2_dir.to_string_lossy().into_owned();

    // Stage the same pmem layer at the canonical jail path `/layers/pmem0.erofs` recorded in `vm.snap`.
    let _staged_pmem2 = jail2
        .stage_readonly_file(&pmem_img_path, "layers/pmem0.erofs")
        .expect("stage Gen-2 pmem layer");
    let staged_snap2 = jail2
        .stage_snapshot_for_load(&saved_snap, Some(&saved_mem), "snapshots")
        .expect("stage Gen-2 snapshot for load");

    let api2_host = jail2.host_path_for("api.sock").unwrap();
    let vsock2_host = jail2.host_path_for("vsock.sock").unwrap();

    let log2_path = host_ext4_work.join("fc2.log");
    let serial2_path = host_ext4_work.join("serial2.log");
    let mut cmd2 = jail2
        .build_jailer_command(
            Path::new(DEFAULT_FIRECRACKER_BIN),
            &["--api-sock".to_string(), "/api.sock".to_string()],
        )
        .expect("build Gen-2 jailer command");
    cmd2.stdin(Stdio::null())
        .stdout(Stdio::from(fs::File::create(&serial2_path).unwrap()))
        .stderr(Stdio::from(fs::File::create(&log2_path).unwrap()))
        .kill_on_drop(true);
    let child2 = cmd2.spawn().expect("spawn jailed Firecracker Gen-2");
    let fc2_pid = jail2.resolve_jailed_pid(child2.id().expect("Gen-2 child pid"));
    assert_ne!(fc2_pid, fc1_pid);
    let mut child2_guard = ChildGuard(Some(child2));

    wait_for_socket(child2_guard.0.as_mut().unwrap(), &api2_host, 5_000).await;

    let (st_load, body_load) = fc_api_request(
        &api2_host,
        "PUT",
        "/snapshot/load",
        &json!({
            "snapshot_path": staged_snap2.snap.jail_path,
            "mem_backend": {
                "backend_type": "File",
                "backend_path": staged_snap2.mem.as_ref().unwrap().jail_path
            },
            "vsock_override": {
                "uds_path": "/vsock.sock"
            },
            "clock_realtime": true,
            "resume_vm": true
        }),
    )
    .await
    .expect("PUT /snapshot/load");
    assert!(
        (200..300).contains(&st_load),
        "PUT /snapshot/load failed ({st_load}): {body_load} (fc2.log={})",
        fs::read_to_string(&log2_path).unwrap_or_default()
    );

    wait_for_vsock_ping(
        child2_guard.0.as_mut().unwrap(),
        &vsock2_host,
        DEFAULT_GUEST_VSOCK_PORT,
        10_000,
    )
    .await;

    let sec2 = inspect_process_jail_security(fc2_pid).expect("inspect Gen-2 security");
    assert!(sec2.has_uid_gid(DEFAULT_JAILER_UID, DEFAULT_JAILER_GID));
    assert!(sec2.has_zero_capabilities());
    assert_eq!(sec2.seccomp_mode, 2);
    assert!(sec2.all_threads_seccomp_filter);
    assert!(sec2.isolated_mount_ns && sec2.is_chroot_isolated(jail2.root_dir()));

    let (rc2, out2, err2) = vsock_exec(
        &vsock2_host,
        DEFAULT_GUEST_VSOCK_PORT,
        "cat /tmp/jailed_ram.txt && cat /etc/jailer-pmem-marker.txt",
    )
    .await;
    assert_eq!(
        rc2, 0,
        "Gen-2 guest exec failed: stdout={out2} stderr={err2}"
    );
    assert!(out2.contains("JAILED_RAM_SURVIVED_88"));
    assert!(out2.contains("JAILED_PMEM_EROFS_OK_2026"));

    // Final teardown verification: no leaked processes, TAPs, mounts, or jail directories.
    child2_guard.kill_and_wait().await;
    if let Some(t) = tap_guard.0.take() {
        t.teardown();
    }
    drop(jail2);

    assert!(!Path::new(&format!("/proc/{fc1_pid}")).exists());
    assert!(!Path::new(&format!("/proc/{fc2_pid}")).exists());
    assert!(!Path::new(&format!("/sys/class/net/{tap_ifname}")).exists());
    assert!(!jail1_dir.exists());
    assert!(!jail2_dir.exists());
    assert!(!mountinfo_contains(&jail1_dir_str));
    assert!(!mountinfo_contains(&jail2_dir_str));
}
