use super::super::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use stratabox_proto::models::BackendKind;

fn bind_unix_socket_without_listen(sock_path: &Path) -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(
        raw_fd >= 0,
        "libc::socket(AF_UNIX) failed: {}",
        std::io::Error::last_os_error()
    );
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };

    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = sock_path.as_os_str().as_bytes();
    assert!(
        bytes.len() < addr.sun_path.len(),
        "test socket path too long ({}): {}",
        bytes.len(),
        sock_path.display()
    );
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr().cast::<libc::c_char>(),
            addr.sun_path.as_mut_ptr(),
            bytes.len(),
        );
    }
    let addr_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    let rc = unsafe {
        libc::bind(
            std::os::fd::AsRawFd::as_raw_fd(&fd),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    assert_eq!(
        rc,
        0,
        "libc::bind({}) failed: {}",
        sock_path.display(),
        std::io::Error::last_os_error()
    );
    fd
}

#[tokio::test]
async fn qmp_connect_until_ready_survives_bind_without_listen_econnrefused_race() {
    use std::io::{BufRead, BufReader as StdBufReader, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
    use std::time::{Duration, Instant};

    let tmp = tempfile::tempdir().unwrap();
    let qmp_sock = tmp.path().join("qmp.sock");

    // Bind without listen() to reproduce QEMU creating the qmp.sock inode right before
    // calling listen() under multi-VM CPU contention.
    let bound_fd = bind_unix_socket_without_listen(&qmp_sock);
    assert!(
        qmp_sock.exists(),
        "qmp.sock inode must exist immediately after bind()"
    );

    let probe_err = StdUnixStream::connect(&qmp_sock)
        .expect_err("connect() before listen() must fail with ECONNREFUSED");
    assert_eq!(probe_err.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(probe_err.raw_os_error(), Some(libc::ECONNREFUSED));

    let async_probe_err = tokio::net::UnixStream::connect(&qmp_sock)
        .await
        .expect_err("tokio UnixStream::connect before listen() must fail with ECONNREFUSED");
    assert_eq!(
        async_probe_err.kind(),
        std::io::ErrorKind::ConnectionRefused
    );

    // Delayed listen() after 90ms (~6 ECONNREFUSED retries at 15ms intervals), followed by
    // QMP greeting + qmp_capabilities + query-status exchange.
    let server_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(90));
        let rc = unsafe { libc::listen(bound_fd.as_raw_fd(), 16) };
        assert_eq!(
            rc,
            0,
            "libc::listen failed: {}",
            std::io::Error::last_os_error()
        );

        let listener = StdUnixListener::from(bound_fd);
        let (mut stream, _) = listener.accept().expect("accept QMP client");
        stream
            .write_all(
                b"{\"QMP\":{\"version\":{\"qemu\":{\"micro\":0,\"minor\":2,\"major\":8}},\"capabilities\":[]}}\n",
            )
            .unwrap();
        stream.flush().unwrap();

        let mut reader = StdBufReader::new(stream.try_clone().unwrap());
        let mut cap_line = String::new();
        reader.read_line(&mut cap_line).unwrap();
        let cap_req: serde_json::Value = serde_json::from_str(&cap_line).unwrap();
        assert_eq!(cap_req["execute"], "qmp_capabilities");

        // Emit an async QMP event before {"return":{}} to verify event skipping during handshake.
        stream
            .write_all(b"{\"event\":\"NIC_RX_FILTER_CHANGED\",\"timestamp\":{\"seconds\":1,\"microseconds\":0}}\n")
            .unwrap();
        stream.write_all(b"{\"return\":{}}\n").unwrap();
        stream.flush().unwrap();

        let mut status_line = String::new();
        reader.read_line(&mut status_line).unwrap();
        let status_req: serde_json::Value = serde_json::from_str(&status_line).unwrap();
        assert_eq!(status_req["execute"], "query-status");
        stream
            .write_all(b"{\"return\":{\"status\":\"postmigrate\",\"running\":false}}\n")
            .unwrap();
        stream.flush().unwrap();
    });

    let started = Instant::now();
    let mut qmp = QmpClient::connect_until_ready(None, &qmp_sock, Duration::from_secs(5))
        .await
        .expect(
            "QmpClient::connect_until_ready must survive bind()-before-listen() ECONNREFUSED window",
        );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(80) && elapsed < Duration::from_secs(2),
        "expected retry recovery shortly after 90ms listen(), took {elapsed:?}"
    );

    let st = qmp
        .execute("query-status", None)
        .await
        .expect("query-status after QMP handshake");
    assert_eq!(st["status"], "postmigrate");
    server_thread.join().expect("join mock QMP server thread");
}

#[tokio::test]
async fn qmp_connect_until_ready_fails_fast_when_child_exits_early() {
    use std::time::{Duration, Instant};
    use stratabox_proto::error::ErrorCode;

    // Child exits before creating qmp.sock (ENOENT) and writes diagnostics to qemu.log.
    let tmp = tempfile::tempdir().unwrap();
    let qmp_sock = tmp.path().join("qmp.sock");
    fs::write(
        tmp.path().join("qemu.log"),
        "qemu-system-x86_64: simulated incoming migration init error\n",
    )
    .unwrap();

    let mut dying_child = tokio::process::Command::new("/bin/sh")
        .args(["-c", "exit 42"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn short-lived child");

    let started = Instant::now();
    let err = match QmpClient::connect_until_ready(
        Some(&mut dying_child),
        &qmp_sock,
        Duration::from_secs(5),
    )
    .await
    {
        Ok(_) => panic!("early QEMU exit must fail immediately"),
        Err(e) => e,
    };
    let elapsed = started.elapsed();
    assert_eq!(err.code, ErrorCode::SandboxFailed);
    assert!(
        elapsed < Duration::from_millis(300),
        "early child exit must abort in < 300ms (not wait full 5s), took {elapsed:?}"
    );
    assert!(
        err.message.contains("QEMU exited early")
            && err
                .message
                .contains("simulated incoming migration init error"),
        "unexpected error message: {}",
        err.message
    );

    // Socket inode is bound without listen() (ECONNREFUSED) and child exits at ~25ms.
    let tmp2 = tempfile::tempdir().unwrap();
    let qmp_sock2 = tmp2.path().join("qmp.sock");
    let _bound_fd = bind_unix_socket_without_listen(&qmp_sock2);

    let mut dying_after_bind = tokio::process::Command::new("/bin/sh")
        .args(["-c", "sleep 0.02; exit 17"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn delayed-exit child");

    let started2 = Instant::now();
    let err2 = match QmpClient::connect_until_ready(
        Some(&mut dying_after_bind),
        &qmp_sock2,
        Duration::from_secs(5),
    )
    .await
    {
        Ok(_) => panic!("early QEMU exit after bind() must fail fast"),
        Err(e) => e,
    };
    let elapsed2 = started2.elapsed();
    assert_eq!(err2.code, ErrorCode::SandboxFailed);
    assert!(
        elapsed2 < Duration::from_millis(300),
        "early child exit after bind() must abort in < 300ms, took {elapsed2:?}"
    );
}

#[test]
fn qemu_cli_aarch64_virt_gic_max_ttyama0_and_init_script_multiarch() {
    use stratabox_proto::elf::HostArch;

    assert_eq!(
        default_qemu_binary_path_for_arch(HostArch::Aarch64),
        Path::new("/usr/bin/qemu-system-aarch64")
    );
    assert_eq!(
        default_qemu_binary_path_for_arch(HostArch::X86_64),
        Path::new("/usr/bin/qemu-system-x86_64")
    );
    assert_eq!(
        detect_qemu_arch(Path::new("/usr/bin/qemu-system-aarch64")),
        HostArch::Aarch64
    );
    assert_eq!(
        detect_qemu_arch(Path::new("/usr/bin/qemu-system-x86_64")),
        HostArch::X86_64
    );
    assert_eq!(qemu_serial_console(HostArch::Aarch64), "ttyAMA0");
    assert_eq!(qemu_serial_console(HostArch::X86_64), "ttyS0");

    let base_input = QemuCliInput {
        backend: BackendKind::FullVm,
        vcpus: 4,
        guest_mem_mb: 1024,
        cid: 42,
        init_user: "root".into(),
        serial_log_path: PathBuf::from("/tmp/rt/serial.log"),
        qmp_sock_path: PathBuf::from("/tmp/rt/qmp.sock"),
        kernel_path: PathBuf::from("/boot/Image-7.0.0"),
        initrd_path: PathBuf::from("/tmp/rt/initramfs.cpio"),
        direct_bios_boot: false,
        detected_disk: None,
        ordered_layers: Vec::new(),
        aligned_pmem_layers: Vec::new(),
        fallback_ro_layers: vec![PathBuf::from("/var/lib/stratabox/base.erofs")],
        layer_blobs: Vec::new(),
        writable_block_dev: Some(PathBuf::from("/tmp/rt/rw.ext4")),
        docker_block_dev: None,
        tap_ifname_and_mac: Some(("dt0_1".into(), "06:00:0a:e9:00:02".into())),
    };

    // 1. ARM64 without DAX pmem: `-machine virt,accel=kvm,gic-version=max,usb=off`, `console=ttyAMA0`.
    let arm_args = build_qemu_cli_args_for_arch(HostArch::Aarch64, &base_input).unwrap();
    let machine_pos = arm_args.iter().position(|a| a == "-machine").unwrap();
    assert_eq!(
        arm_args[machine_pos + 1],
        "virt,accel=kvm,gic-version=max,usb=off"
    );
    let append_pos = arm_args.iter().position(|a| a == "-append").unwrap();
    let arm_cmdline = &arm_args[append_pos + 1];
    assert!(arm_cmdline.starts_with("console=ttyAMA0 "));
    assert!(!arm_cmdline.contains("ttyS0"));
    for forbidden_x86_flag in ["q35", "microvm", "vmport=off", "-no-acpi", "i8042.noaux"] {
        assert!(
            !arm_args.iter().any(|a| a.contains(forbidden_x86_flag)),
            "aarch64 QEMU CLI must omit x86-only '{forbidden_x86_flag}': {arm_args:?}"
        );
    }

    // 2. ARM64 with DAX pmem attached: appends `,nvdimm=on` and memory slots/maxmem.
    let mut arm_pmem_input = base_input.clone();
    arm_pmem_input.fallback_ro_layers.clear();
    arm_pmem_input.aligned_pmem_layers = vec![(
        PathBuf::from("/var/lib/stratabox/base.pmem.erofs"),
        64 * 1024 * 1024,
    )];
    let arm_pmem_args = build_qemu_cli_args_for_arch(HostArch::Aarch64, &arm_pmem_input).unwrap();
    let pmem_machine_pos = arm_pmem_args.iter().position(|a| a == "-machine").unwrap();
    assert_eq!(
        arm_pmem_args[pmem_machine_pos + 1],
        "virt,accel=kvm,gic-version=max,usb=off,nvdimm=on"
    );
    assert!(arm_pmem_args
        .iter()
        .any(|a| a.starts_with("virtio-pmem-pci,memdev=pmem0")));

    // 3. x86_64 FullVm keeps `q35` + `console=ttyS0`.
    let x86_args = build_qemu_cli_args_for_arch(HostArch::X86_64, &base_input).unwrap();
    let x86_machine_pos = x86_args.iter().position(|a| a == "-machine").unwrap();
    assert_eq!(
        x86_args[x86_machine_pos + 1],
        "q35,accel=kvm,nvdimm=on,usb=off,vmport=off"
    );
    let x86_append_pos = x86_args.iter().position(|a| a == "-append").unwrap();
    assert!(x86_args[x86_append_pos + 1].starts_with("console=ttyS0 "));

    // 4. Guest `/init` script supports multiarch `aarch64-linux-gnu` and `/lib/ld-linux-aarch64.so.1`.
    let init_sh = render_guest_init_script();
    assert!(init_sh.contains("usr/lib/aarch64-linux-gnu"));
    assert!(init_sh.contains("lib/aarch64-linux-gnu"));
    assert!(init_sh.contains("/lib/ld-linux-aarch64.so.1"));
}

#[test]
fn qemu_cli_and_guest_init_script_support_multidev_erofs_layer_blobs() {
    use std::process::Command as StdCommand;
    use stratabox_proto::elf::HostArch;

    let input = QemuCliInput {
        backend: BackendKind::FullVm,
        vcpus: 4,
        guest_mem_mb: 1024,
        cid: 55,
        init_user: "root".into(),
        serial_log_path: PathBuf::from("/tmp/rt/serial.log"),
        qmp_sock_path: PathBuf::from("/tmp/rt/qmp.sock"),
        kernel_path: PathBuf::from("/boot/vmlinux"),
        initrd_path: PathBuf::from("/tmp/rt/initramfs.cpio"),
        direct_bios_boot: false,
        detected_disk: None,
        ordered_layers: Vec::new(),
        aligned_pmem_layers: vec![
            (
                PathBuf::from("/var/lib/stratabox/meta0.erofs"),
                64 * 1024 * 1024,
            ),
            (
                PathBuf::from("/var/lib/stratabox/single1.erofs"),
                32 * 1024 * 1024,
            ),
        ],
        fallback_ro_layers: Vec::new(),
        layer_blobs: vec![
            Some(PathBuf::from("/var/lib/stratabox/blob0.erofs")),
            None,
        ],
        writable_block_dev: Some(PathBuf::from("/tmp/rt/rw.ext4")),
        docker_block_dev: Some(PathBuf::from("/tmp/rt/docker.ext4")),
        tap_ifname_and_mac: None,
    };

    for arch in [HostArch::X86_64, HostArch::Aarch64] {
        let args = build_qemu_cli_args_for_arch(arch, &input).unwrap();
        let append_pos = args.iter().position(|a| a == "-append").unwrap();
        let cmdline = &args[append_pos + 1];
        assert!(
            cmdline.contains("stratabox.layers=2"),
            "{arch:?}: {cmdline}"
        );
        assert!(
            cmdline.contains("stratabox.layer_devs=pmem0:vda,pmem1"),
            "{arch:?}: {cmdline}"
        );
        assert!(
            cmdline.contains("stratabox.rw_dev=vdb"),
            "{arch:?}: {cmdline}"
        );
        assert!(
            cmdline.contains("stratabox.docker_dev=vdc"),
            "{arch:?}: {cmdline}"
        );
        assert!(args.iter().any(|a| {
            a == "file=/var/lib/stratabox/blob0.erofs,if=none,format=raw,readonly=on,id=layerblob0"
        }));
        assert!(args.iter().any(|a| a == "virtio-blk-pci,drive=layerblob0"));
    }

    let init_sh = render_guest_init_script();
    assert!(!init_sh.contains("{{") && !init_sh.contains("}}"));
    assert!(init_sh.contains(r#"META_SHORT="${ITEM%%:*}""#));
    assert!(init_sh.contains(r#"BLOB_SHORT="${ITEM#*:}""#));
    assert!(init_sh.contains(
        r#"mount -t erofs -o "ro,device=/dev/$BLOB_SHORT" "/dev/$META_SHORT" "/mnt/lower/$i""#
    ));

    if Path::new("/bin/busybox").is_file() {
        let tmp = tempfile::tempdir().unwrap();
        let script_path = tmp.path().join("init_check.sh");
        fs::write(&script_path, init_sh.as_bytes()).unwrap();
        let syntax = StdCommand::new("/bin/busybox")
            .args(["sh", "-n"])
            .arg(&script_path)
            .status()
            .unwrap();
        assert!(syntax.success(), "guest /init failed busybox sh -n syntax check");

        // Extract `nth_csv` + layer loop behavior and verify mock execution for `pmem0:vda,pmem1`.
        let loop_start = init_sh.find("nth_csv() {").expect("nth_csv in /init");
        let loop_end = init_sh
            .find("if [ \"$STRATABOX_RW\" = \"1\" ]; then")
            .expect("STRATABOX_RW block in /init");
        let nth_end = init_sh[loop_start..]
            .find("\n}\n")
            .map(|o| loop_start + o + 3)
            .unwrap();
        let cur_idx_start = init_sh.find("CUR_IDX=0").expect("CUR_IDX=0 in /init");
        let harness_sh = format!(
            "set -eu\n{}\nwait_bdev() {{ echo \"WAIT:$1\"; }}\nmkdir() {{ :; }}\nmount() {{ echo \"MOUNT:$*\"; }}\nSTRATABOX_LAYERS=2\nSTRATABOX_LAYER_DEVS=\"pmem0:vda,pmem1\"\n{}\necho \"LOWERDIRS=$LOWERDIRS\"\n",
            &init_sh[loop_start..nth_end],
            &init_sh[cur_idx_start..loop_end],
        );
        let out = StdCommand::new("/bin/busybox")
            .args(["sh", "-c", &harness_sh])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("WAIT:/dev/pmem0\n"), "stdout={stdout}");
        assert!(stdout.contains("WAIT:/dev/vda\n"), "stdout={stdout}");
        assert!(
            stdout.contains("MOUNT:-t erofs -o ro,device=/dev/vda /dev/pmem0 /mnt/lower/0\n"),
            "stdout={stdout}"
        );
        assert!(stdout.contains("WAIT:/dev/pmem1\n"), "stdout={stdout}");
        assert!(
            stdout.contains("MOUNT:-t erofs -o ro,dax /dev/pmem1 /mnt/lower/1\n"),
            "stdout={stdout}"
        );
        assert!(
            stdout.contains("LOWERDIRS=/mnt/lower/0:/mnt/lower/1\n"),
            "stdout={stdout}"
        );
    }
}
