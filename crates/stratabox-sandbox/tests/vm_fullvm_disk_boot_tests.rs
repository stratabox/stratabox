//! QEMU `FullVm` integration tests for `virtio-gpu` DRM (`/dev/dri/card0` `DRM_IOCTL_VERSION`),
//! `cgroup2` guest filesystem hierarchy, and bootable `qcow2` / MBR-partitioned `raw` OS images
//! running `/sbin/init` as PID 1.

mod common;

use common::{build_ext4_image_from_dir, rpc_exec, TestRuntimeGuard};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, CreateSandboxRequest, FileWriteRequest};
use stratabox_proto::rpc::{read_rpc_response, write_rpc_request, AetherRpcRequest, FileOpRequest};
use stratabox_sandbox::{SandboxRuntime, SandboxSpawnSpec};

#[tokio::test]
async fn fullvm_bootable_qcow2_and_partitioned_raw_disk_os_with_sbin_init_drm_and_cgroup2() {
    let harness = TestRuntimeGuard::new_vm();

    // Layered `FullVm` `virtio-gpu` DRM (`/dev/dri/card0` `DRM_IOCTL_VERSION`) and
    // `/etc`, `/var`, `/tmp`, `devtmpfs`, `sysfs`, and `cgroup2` verification.
    let layered_id = SandboxId::generate("edge01", BackendKind::FullVm).unwrap();
    let (layered_rootfs, layered_rt) = harness.prepare_bare_rootfs(&layered_id);
    let layered_vm = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: layered_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::FullVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: layered_rt,
            },
            &layered_rootfs,
        )
        .await
        .expect("spawn layered FullVm");

    // Compile a standalone Rust probe binary via `rustc` that opens `/dev/dri/card0`
    // inside the FullVm and issues `DRM_IOCTL_VERSION` (`0xc0406400`).
    let drm_src = harness.temp_dir.path().join("drm_probe.rs");
    let drm_bin = harness.temp_dir.path().join("drm_probe");
    fs::write(
        &drm_src,
        r#"
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;

#[repr(C)]
struct DrmVersion {
    version_major: i32,
    version_minor: i32,
    version_patchlevel: i32,
    name_len: usize,
    name: *mut u8,
    date_len: usize,
    date: *mut u8,
    desc_len: usize,
    desc: *mut u8,
}

extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

fn main() {
    let f = OpenOptions::new().read(true).write(true).open("/dev/dri/card0").expect("open card0");
    let mut name_buf = [0u8; 64];
    let mut ver = DrmVersion {
        version_major: 0,
        version_minor: 0,
        version_patchlevel: 0,
        name_len: name_buf.len(),
        name: name_buf.as_mut_ptr(),
        date_len: 0,
        date: std::ptr::null_mut(),
        desc_len: 0,
        desc: std::ptr::null_mut(),
    };
    let rc = unsafe { ioctl(f.as_raw_fd(), 0xc040_6400, &mut ver as *mut DrmVersion) };
    assert_eq!(rc, 0, "DRM_IOCTL_VERSION failed");
    let driver = std::str::from_utf8(&name_buf[..ver.name_len]).unwrap().trim_end_matches('\0');
    println!("DRM_DRIVER={driver}");
}
"#,
    )
    .unwrap();
    let rustc_st = Command::new("rustc")
        .arg("-O")
        .arg(&drm_src)
        .arg("-o")
        .arg(&drm_bin)
        .status()
        .expect("compile drm_probe.rs with rustc");
    assert!(rustc_st.success(), "rustc failed compiling drm_probe.rs");

    let mut upload_stream = harness
        .runtime
        .connect_aether(&layered_id, &layered_vm.aether_endpoint)
        .await
        .unwrap();
    let mut write_req =
        FileWriteRequest::from_bytes("/tmp/drm_probe", &fs::read(&drm_bin).unwrap());
    write_req.mode = Some(0o755);
    write_rpc_request(
        &mut upload_stream,
        1,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Write(write_req),
        },
    )
    .await
    .unwrap();
    let _ = read_rpc_response(&mut upload_stream)
        .await
        .unwrap()
        .unwrap();
    drop(upload_stream);

    let drm_and_fs_probe = "\
        chmod +x /tmp/drm_probe && /tmp/drm_probe && \
        [ -c /dev/dri/card0 ] && [ -c /dev/dri/renderD128 ] && \
        for p in /etc/passwd /etc/group /etc/hosts /etc/hostname /etc/resolv.conf /etc/os-release /var/tmp /var/log /tmp /sys/fs/cgroup/cgroup.controllers; do \
            [ -e \"$p\" ] || exit 11; \
        done && \
        grep -q memory /sys/fs/cgroup/cgroup.controllers && echo CGROUP2_OK";

    let drm_res = rpc_exec(
        &harness.runtime,
        &layered_id,
        &layered_vm.aether_endpoint,
        drm_and_fs_probe,
    )
    .await;
    assert_eq!(drm_res.exit_code, 0, "stderr: {}", drm_res.stderr);
    assert!(
        drm_res.stdout.contains("DRM_DRIVER=virtio_gpu") && drm_res.stdout.contains("CGROUP2_OK"),
        "unexpected FullVm DRM/cgroup2 output:\n{}",
        drm_res.stdout
    );
    harness.runtime.stop(&layered_id).await.unwrap();

    // Build a Linux OS root filesystem tree with `/sbin/init`, convert to `.qcow2`,
    // and boot `BackendKind::FullVm` via `base_layer = Some(<qcow2_path>)`.
    let os_dir = harness.temp_dir.path().join("disk_os_tree");
    for sub in [
        "sbin",
        "bin",
        "etc",
        "var/lib",
        "var/log",
        "var/tmp",
        "tmp",
        "root",
        "workspace",
    ] {
        fs::create_dir_all(os_dir.join(sub)).unwrap();
    }
    fs::copy("/bin/busybox", os_dir.join("bin/busybox")).unwrap();
    for applet in [
        "sh", "cat", "grep", "sleep", "mkdir", "ls", "rm", "chmod", "uname",
    ] {
        let _ = std::os::unix::fs::symlink("/bin/busybox", os_dir.join("bin").join(applet));
    }
    fs::write(
        os_dir.join("etc/os-release"),
        b"NAME=\"Custom FullVM Disk OS\"\nID=custom-fullvm-disk\nVERSION_ID=\"26.04\"\n",
    )
    .unwrap();
    fs::write(
        os_dir.join("var/lib/prebaked.txt"),
        b"DISK_IMAGE_PREBAKED_42\n",
    )
    .unwrap();

    // `/sbin/init` executed as PID 1 on the booted disk OS.
    let sbin_init = r#"#!/bin/busybox sh
echo "FULLVM_DISK_SBIN_INIT_PID=$$" > /run/sbin-init.marker
mkdir -p /var/log
echo "disk-os-booted" > /var/log/boot.log
while true; do
    sleep 5
done
"#;
    fs::write(os_dir.join("sbin/init"), sbin_init.as_bytes()).unwrap();
    fs::set_permissions(os_dir.join("sbin/init"), fs::Permissions::from_mode(0o755)).unwrap();

    let raw_ext4_path = harness.temp_dir.path().join("fullvm-root.raw");
    build_ext4_image_from_dir(Some(&os_dir), &raw_ext4_path, 64);

    let qcow2_path = harness.temp_dir.path().join("fullvm-root.qcow2");
    let conv = Command::new("qemu-img")
        .args(["convert", "-f", "raw", "-O", "qcow2"])
        .arg(&raw_ext4_path)
        .arg(&qcow2_path)
        .status()
        .expect("qemu-img convert to qcow2");
    assert!(conv.success());
    let qcow2_mtime_before = fs::metadata(&qcow2_path).unwrap().modified().unwrap();

    // Arbitrary host paths are rejected unless allowlisted; verify `/etc/passwd` is rejected,
    // then allowlist this test's `temp_dir` for the disk-image tests.
    let evil_id = SandboxId::generate("edge01", BackendKind::FullVm).unwrap();
    let (evil_rootfs, evil_rt) = harness.prepare_bare_rootfs(&evil_id);
    let mut evil_env = BTreeMap::new();
    evil_env.insert("vm_image".into(), "/etc/passwd".into());
    evil_env.insert("STRATABOX_VM_DISK_DIRECT".into(), "1".into());
    assert!(
        harness
            .runtime
            .spawn(
                &SandboxSpawnSpec {
                    sandbox_id: evil_id,
                    request: CreateSandboxRequest {
                        backend: BackendKind::FullVm,
                        memory_limit_mb: 256,
                        cpu_cores_limit: 2,
                        env: evil_env,
                        ..Default::default()
                    },
                    host_runtime_dir: evil_rt,
                },
                &evil_rootfs,
            )
            .await
            .is_err(),
        "FullVm spawn with unauthorized env[vm_image]=/etc/passwd must fail"
    );

    harness
        .runtime
        .set_vm_image_allowlist_dirs(vec![harness.temp_dir.path().to_path_buf()]);

    let qcow_id = SandboxId::generate("edge01", BackendKind::FullVm).unwrap();
    let (qcow_rootfs, qcow_rt) = harness.prepare_bare_rootfs(&qcow_id);
    let qcow_vm = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: qcow_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::FullVm,
                    base_layer: Some(qcow2_path.to_string_lossy().into_owned()),
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: qcow_rt,
            },
            &qcow_rootfs,
        )
        .await
        .expect("boot FullVm from qcow2 disk image");

    let qpid = qcow_vm.pid.unwrap();
    let qcmd = fs::read_to_string(format!("/proc/{qpid}/cmdline"))
        .unwrap_or_default()
        .replace('\0', " ");
    assert!(
        qcmd.contains("if=virtio,format=qcow2"),
        "expected `-drive file=...,if=virtio,format=qcow2` in QEMU cmdline: {qcmd}"
    );

    let disk_check = rpc_exec(
        &harness.runtime,
        &qcow_id,
        &qcow_vm.aether_endpoint,
        "for _ in 1 2 3 4 5; do [ -f /run/sbin-init.marker ] && break; sleep 0.05; done && \
         cat /run/sbin-init.marker && \
         cat /etc/os-release && \
         cat /var/lib/prebaked.txt && \
         grep ' / ext4 rw' /proc/mounts && \
         [ -c /dev/dri/card0 ] && echo DRI_CARD0_LIVE && \
         echo PERSIST_ACROSS_SNAP > /var/lib/mutated.txt",
    )
    .await;
    assert_eq!(disk_check.exit_code, 0, "stderr: {}", disk_check.stderr);
    assert!(
        disk_check.stdout.contains("FULLVM_DISK_SBIN_INIT_PID=1"),
        "expected /sbin/init as PID 1:\n{}",
        disk_check.stdout
    );
    assert!(disk_check.stdout.contains("ID=custom-fullvm-disk"));
    assert!(disk_check.stdout.contains("DISK_IMAGE_PREBAKED_42"));
    assert!(disk_check.stdout.contains("/dev/vda / ext4 rw"));
    assert!(disk_check.stdout.contains("DRI_CARD0_LIVE"));

    // Verify QMP snapshot pause + resume preserves mutated disk state while base `.qcow2` stays untouched.
    harness
        .runtime
        .pause(&qcow_id)
        .await
        .expect("pause qcow2 FullVm");
    harness
        .runtime
        .resume(&qcow_id)
        .await
        .expect("resume qcow2 FullVm");
    let post_resume = rpc_exec(
        &harness.runtime,
        &qcow_id,
        &qcow_vm.aether_endpoint,
        "cat /var/lib/mutated.txt",
    )
    .await;
    assert_eq!(post_resume.stdout.trim(), "PERSIST_ACROSS_SNAP");
    harness.runtime.stop(&qcow_id).await.unwrap();
    assert_eq!(
        fs::metadata(&qcow2_path).unwrap().modified().unwrap(),
        qcow2_mtime_before,
        "base qcow2 image must not be modified by CoW overlay"
    );

    // Boot an MBR-partitioned `raw` disk image (`/dev/vda1` ext4 containing `/sbin/init`).
    let part_disk = harness.temp_dir.path().join("partitioned-os.raw");
    {
        let f = fs::File::create(&part_disk).unwrap();
        f.set_len(72 * 1024 * 1024).unwrap();
    }
    let mut sfdisk = Command::new("sfdisk")
        .arg("--quiet")
        .arg(&part_disk)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("sfdisk");
    sfdisk
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"label: dos\n2048,,L,*\n")
        .unwrap();
    assert!(sfdisk.wait().unwrap().success());

    // Splice the 64 MiB `raw_ext4_path` partition payload at sector 2048 (`1 MiB` offset).
    {
        use std::os::unix::fs::FileExt as _;
        let ext4_bytes = fs::read(&raw_ext4_path).unwrap();
        let dst = fs::OpenOptions::new().write(true).open(&part_disk).unwrap();
        dst.write_all_at(&ext4_bytes, 2048 * 512).unwrap();
        dst.sync_all().unwrap();
    }

    let part_id = SandboxId::generate("edge01", BackendKind::FullVm).unwrap();
    let (part_rootfs, part_rt) = harness.prepare_bare_rootfs(&part_id);
    let mut env = BTreeMap::new();
    env.insert("vm_image".into(), part_disk.to_string_lossy().into_owned());
    let part_vm = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: part_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::FullVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    env,
                    ..Default::default()
                },
                host_runtime_dir: part_rt,
            },
            &part_rootfs,
        )
        .await
        .expect("boot FullVm from partitioned raw disk image");

    let part_check = rpc_exec(
        &harness.runtime,
        &part_id,
        &part_vm.aether_endpoint,
        "for _ in 1 2 3 4 5; do [ -f /run/sbin-init.marker ] && break; sleep 0.05; done && \
         cat /run/sbin-init.marker && grep '/dev/vda1 / ext4 rw' /proc/mounts",
    )
    .await;
    assert_eq!(part_check.exit_code, 0, "stderr: {}", part_check.stderr);
    assert!(part_check.stdout.contains("FULLVM_DISK_SBIN_INIT_PID=1"));
    assert!(part_check.stdout.contains("/dev/vda1 / ext4 rw"));
    harness.runtime.stop(&part_id).await.unwrap();
}
