use super::server::is_all_zero;
use super::*;
use std::fs::OpenOptions;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn uffd_abi_constants_match_linux_x86_64() {
    use stratabox_proto::elf::HostArch;

    assert_eq!(SYS_USERFAULTFD, libc::SYS_userfaultfd);
    assert_eq!(
        abi::sys_userfaultfd_for_arch(HostArch::X86_64),
        abi::SYS_USERFAULTFD_X86_64
    );
    assert_eq!(
        abi::sys_userfaultfd_for_arch(HostArch::Aarch64),
        abi::SYS_USERFAULTFD_AARCH64
    );
    assert_eq!(abi::SYS_USERFAULTFD_X86_64, 323);
    assert_eq!(abi::SYS_USERFAULTFD_AARCH64, 282);
    assert!(abi::host_page_size() >= 4096 && abi::host_page_size().is_power_of_two());
    assert_eq!(UFFD_API, 0xAA);
    assert_eq!(UFFDIO_API, 0xc018_aa3f);
    assert_eq!(UFFDIO_REGISTER, 0xc020_aa00);
    assert_eq!(UFFDIO_UNREGISTER, 0x8010_aa01);
    assert_eq!(UFFDIO_WAKE, 0x8010_aa02);
    assert_eq!(UFFDIO_COPY, 0xc028_aa03);
    assert_eq!(UFFDIO_ZEROPAGE, 0xc020_aa04);
    assert_eq!(FICLONE, 0x4004_9409);
    assert_eq!(size_of::<UffdMsg>(), 32);
    assert_eq!(size_of::<UffdioApi>(), 24);
    assert_eq!(size_of::<UffdioRange>(), 16);
    assert_eq!(size_of::<UffdioRegister>(), 32);
    assert_eq!(size_of::<UffdioCopy>(), 40);
    assert_eq!(size_of::<UffdioZeropage>(), 32);

    // Verify 16 KiB (Apple Silicon Linux VM) and 64 KiB (NVIDIA Grace) UFFD mapping page sizes.
    for arm64_page_sz in [16_384usize, 65_536usize] {
        let m: GuestRegionUffdMapping = serde_json::from_str(&format!(
            r#"{{"base_host_virt_addr":{arm64_page_sz},"size":{},"offset":0,"page_size":{arm64_page_sz}}}"#,
            arm64_page_sz * 4
        ))
        .unwrap();
        assert_eq!(m.effective_page_size(), arm64_page_sz);
    }
}

#[test]
fn guest_region_mapping_parses_firecracker_v118_wire_json() {
    let wire = r#"[{"base_host_virt_addr":128788128071680,"size":134217728,"offset":0,"page_size":4096,"page_size_kib":4096}]"#;
    let mappings: Vec<GuestRegionUffdMapping> = serde_json::from_str(wire).unwrap();
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].base_host_virt_addr, 128_788_128_071_680);
    assert_eq!(mappings[0].size, 134_217_728);
    assert_eq!(mappings[0].offset, 0);
    assert_eq!(mappings[0].effective_page_size(), 4096);

    let legacy: GuestRegionUffdMapping = serde_json::from_str(
        r#"{"base_host_virt_addr":4096,"size":8192,"offset":0,"page_size_kib":4096}"#,
    )
    .unwrap();
    assert_eq!(legacy.effective_page_size(), 4096);

    let synthetic_kib: GuestRegionUffdMapping = serde_json::from_str(
        r#"{"base_host_virt_addr":4096,"size":8192,"offset":0,"page_size_kib":4}"#,
    )
    .unwrap();
    assert_eq!(synthetic_kib.effective_page_size(), 4096);

    let huge_kib: GuestRegionUffdMapping = serde_json::from_str(
        r#"{"base_host_virt_addr":2097152,"size":4194304,"offset":0,"page_size_kib":2048}"#,
    )
    .unwrap();
    assert_eq!(huge_kib.effective_page_size(), 2 * 1024 * 1024);
}

#[test]
fn capability_supported_for_uid_logic() {
    let cap_root_only = UffdCapability {
        privileged_ok: true,
        unprivileged_sysctl: Some(0),
        api_features: 0,
        api_ioctls: 0,
        dev_userfaultfd_exists: true,
        probe_error: None,
    };
    assert!(cap_root_only.supported_for_uid(0));
    assert!(!cap_root_only.supported_for_uid(65534));

    let cap_unpriv = UffdCapability {
        unprivileged_sysctl: Some(1),
        ..cap_root_only.clone()
    };
    assert!(cap_unpriv.supported_for_uid(0));
    assert!(cap_unpriv.supported_for_uid(65534));

    let cap_disabled = UffdCapability {
        privileged_ok: false,
        unprivileged_sysctl: Some(1),
        ..cap_root_only
    };
    assert!(!cap_disabled.supported_for_uid(0));
    assert!(!cap_disabled.supported_for_uid(65534));
}

#[test]
fn snapshot_id_validation_rejects_traversal() {
    assert!(validate_snapshot_id("snap-01_base.v1").is_ok());
    for bad in [
        "", ".", "..", "../etc", "a/b", "a\\b", ".hidden", "foo..bar", "a b",
    ] {
        assert!(
            validate_snapshot_id(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }
}

#[test]
fn sparse_extent_map_from_fd_preserves_caller_file_offset() {
    let tmp = tempfile::TempDir::new().unwrap();
    let p = tmp.path().join("sparse.bin");
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&p)
        .unwrap();
    f.set_len(64 * 1024).unwrap();
    f.write_all_at(b"ABCD", 8192).unwrap();
    f.seek(SeekFrom::Start(8192)).unwrap();

    let map = SparseExtentMap::from_fd(f.as_raw_fd(), 64 * 1024).unwrap();
    assert!(map.contains_offset(8192));

    let mut got = [0u8; 4];
    f.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ABCD", "from_fd must restore caller file cursor");
}

#[test]
fn uffd_server_closes_uffd_cleanly_on_out_of_bounds_unrecoverable_fault() {
    use crate::common::proc_fs::create_pipe_cloexec;
    use std::os::unix::net::UnixStream;

    const PAGE: usize = 4096;
    let tmp = tempfile::TempDir::new().unwrap();
    let mem_path = tmp.path().join("tiny.mem");
    let sock_path = tmp.path().join("uffd-oob.sock");

    let f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&mem_path)
        .unwrap();
    f.set_len((2 * PAGE) as u64).unwrap();
    drop(f);

    let mut server = UffdServer::start(&sock_path, UffdBacking::FullFile(mem_path), None).unwrap();

    // Pass the read end of a pipe as the synthetic `uffd` fd so we can inject an out-of-bounds
    // `UFFD_EVENT_PAGEFAULT` deterministically on any host without triggering SIGBUS.
    let (pipe_r, pipe_w) = create_pipe_cloexec().unwrap();
    let base_addr: u64 = 0x7000_0000_0000;
    let mapping = GuestRegionUffdMapping {
        base_host_virt_addr: base_addr,
        size: PAGE,
        offset: 0,
        page_size: Some(PAGE),
        page_size_kib: Some(PAGE),
    };
    let stream = UnixStream::connect(&sock_path).unwrap();
    send_uffd_handshake(stream.as_raw_fd(), pipe_r.as_raw_fd(), &[mapping]).unwrap();
    drop(stream);
    drop(pipe_r);

    let mut oob_msg = UffdMsg {
        event: UFFD_EVENT_PAGEFAULT,
        ..Default::default()
    };
    oob_msg.arg.pagefault = UffdPagefaultArg {
        flags: 0,
        address: base_addr + (4 * PAGE as u64),
        ptid: 1,
        _pad: 0,
    };
    let written = unsafe {
        libc::write(
            pipe_w.as_raw_fd(),
            (&oob_msg as *const UffdMsg).cast::<libc::c_void>(),
            size_of::<UffdMsg>(),
        )
    };
    assert_eq!(written, size_of::<UffdMsg>() as isize);

    let deadline = Instant::now() + Duration::from_secs(3);
    while server.is_running() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !server.is_running(),
        "UffdServer must exit and close uffd_fd on unrecoverable out-of-bounds fault"
    );
    assert!(
        server.metrics_snapshot().errors >= 1,
        "expected errors >= 1 on out-of-bounds fault"
    );
    drop(pipe_w);
    server.shutdown();
}

#[test]
fn uffd_server_recovers_from_concurrent_madvise_dontneed_eagain() {
    if !probe_uffd_support().privileged_ok {
        return;
    }

    use std::os::unix::net::UnixStream;
    use std::ptr;
    use std::sync::mpsc;
    use tempfile::TempDir;

    let page_sz = abi::host_page_size();
    const DATA_PAGES: usize = 1024;
    const BALLOON_PAGES: usize = 1024;
    const TOTAL_PAGES: usize = DATA_PAGES + BALLOON_PAGES;

    let tmp = TempDir::new().unwrap();
    let mem_path = tmp.path().join("race.mem");
    let sock_path = tmp.path().join("uffd-race.sock");

    let f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&mem_path)
        .expect("create backing file");
    f.set_len((TOTAL_PAGES * page_sz) as u64).unwrap();
    let zero_buf = vec![0u8; page_sz];
    for p in 0..DATA_PAGES {
        match p % 8 {
            0..=3 => {
                let mut buf = vec![0u8; page_sz];
                let tag = (p as u32).to_le_bytes();
                buf[0..4].copy_from_slice(&tag);
                buf[page_sz - 4..page_sz].copy_from_slice(&tag);
                buf[4..page_sz - 4].fill(((p & 0x7f) as u8) | 0x80);
                f.write_all_at(&buf, (p * page_sz) as u64).unwrap();
            }
            4 => {
                f.write_all_at(&zero_buf, (p * page_sz) as u64).unwrap();
            }
            _ => {}
        }
    }
    drop(f);

    let mut server = UffdServer::start_with_config(
        &sock_path,
        UffdBacking::FullFile(mem_path),
        None,
        UffdServerConfig {
            readahead_pages: 4,
            handshake_timeout: Duration::from_secs(5),
        },
    )
    .expect("start UffdServer");

    struct MmapGuard {
        ptr: *mut u8,
        len: usize,
    }
    unsafe impl Send for MmapGuard {}
    unsafe impl Sync for MmapGuard {}
    impl Drop for MmapGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
            }
        }
    }

    let total_len = TOTAL_PAGES * page_sz;
    let raw_ptr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            total_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(raw_ptr, libc::MAP_FAILED, "mmap failed");
    let region = Arc::new(MmapGuard {
        ptr: raw_ptr.cast::<u8>(),
        len: total_len,
    });

    let uffd = create_userfaultfd(libc::O_CLOEXEC | libc::O_NONBLOCK).expect("create uffd");
    let _api = uffd_api_handshake(uffd.as_raw_fd(), UFFD_FEATURE_EVENT_REMOVE)
        .expect("UFFDIO_API with EVENT_REMOVE");
    uffd_register_missing(uffd.as_raw_fd(), region.ptr as u64, region.len as u64)
        .expect("UFFDIO_REGISTER");

    let mapping = GuestRegionUffdMapping {
        base_host_virt_addr: region.ptr as u64,
        size: region.len,
        offset: 0,
        page_size: Some(page_sz),
        page_size_kib: Some(page_sz),
    };
    let stream = UnixStream::connect(&sock_path).expect("connect uffd.sock");
    send_uffd_handshake(stream.as_raw_fd(), uffd.as_raw_fd(), &[mapping])
        .expect("send SCM_RIGHTS handshake");
    drop(stream);

    let stop_hammer = Arc::new(AtomicBool::new(false));
    let hammer_started = Arc::new(AtomicBool::new(false));

    let r_hammer = Arc::clone(&region);
    let s_hammer = Arc::clone(&stop_hammer);
    let h_started = Arc::clone(&hammer_started);
    let hammer_thread = thread::spawn(move || {
        let base = unsafe { r_hammer.ptr.add(DATA_PAGES * page_sz) }.cast::<libc::c_void>();
        let len = BALLOON_PAGES * page_sz;
        let mut iters = 0u64;
        while !s_hammer.load(Ordering::Acquire) {
            let rc = unsafe { libc::madvise(base, len, libc::MADV_DONTNEED) };
            assert_eq!(rc, 0, "madvise(MADV_DONTNEED) failed");
            h_started.store(true, Ordering::Release);
            iters += 1;
            if iters.is_multiple_of(4) {
                thread::sleep(Duration::from_micros(10));
            }
        }
    });

    while !hammer_started.load(Ordering::Acquire) {
        thread::yield_now();
    }

    let (done_tx, done_rx) = mpsc::channel::<usize>();
    let mut faulters = Vec::new();
    for worker in 0..2usize {
        let r = Arc::clone(&region);
        let tx = done_tx.clone();
        let start_p = worker * (DATA_PAGES / 2);
        let end_p = start_p + (DATA_PAGES / 2);
        faulters.push(thread::spawn(move || {
            let mut page_buf = vec![0u8; page_sz];
            for p in start_p..end_p {
                unsafe {
                    ptr::copy_nonoverlapping(r.ptr.add(p * page_sz), page_buf.as_mut_ptr(), page_sz);
                }
                match p % 8 {
                    0..=3 => {
                        let tag = (p as u32).to_le_bytes();
                        assert_eq!(&page_buf[0..4], &tag, "corrupt header on page {p}");
                        assert_eq!(
                            &page_buf[page_sz - 4..page_sz],
                            &tag,
                            "corrupt trailer on page {p}"
                        );
                    }
                    _ => {
                        assert!(is_all_zero(&page_buf), "expected zero page at {p}");
                    }
                }
            }
            let _ = tx.send(worker);
        }));
    }
    drop(done_tx);

    for _ in 0..2 {
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("UFFD faulter hung — page fault was dropped on EAGAIN!");
    }
    stop_hammer.store(true, Ordering::Release);
    for t in faulters {
        t.join().unwrap();
    }
    hammer_thread.join().unwrap();

    let snap = server.metrics_snapshot();
    assert_eq!(snap.errors, 0, "expected zero UFFD errors: {snap:?}");
    assert!(
        snap.remove_events >= 1,
        "expected UFFD_EVENT_REMOVE events during race: {snap:?}"
    );
    assert!(
        snap.eagain_retries >= 1,
        "expected concurrent madvise to trigger EAGAIN retries: {snap:?}"
    );
    assert!(
        snap.zero_pages_served >= (DATA_PAGES / 2) as u64,
        "expected all zero/hole pages served: {snap:?}"
    );
    assert!(
        snap.faults_served >= (DATA_PAGES / 2) as u64,
        "expected demand faults served: {snap:?}"
    );

    drop(uffd);
    drop(region);
    server.shutdown();
}
