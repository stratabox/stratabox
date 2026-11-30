//! Linux `userfaultfd(2)` server demand-paging, `UFFD_EVENT_REMOVE` balloon invalidation,
//! multi-layer `DiffChain` read-ahead boundary, and sparse extent compaction tests.

mod common;

use common::{count_uffd_threads, create_sparse_file, fill_pattern_page, PAGE_SIZE};
use parking_lot::RwLock;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::ptr;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use stratabox_sandbox::uffd::{
    create_userfaultfd, measure_sparse_mem_file, merge_diff_into_base, probe_uffd_support,
    send_uffd_handshake, uffd_api_handshake, uffd_register_missing, DiffSnapshotChain,
    GuestRegionUffdMapping, SparseExtentMap, UffdBacking, UffdServer, UffdServerConfig,
    UFFD_FEATURE_EVENT_REMOVE,
};
use tempfile::TempDir;

/// Shared read lock for concurrent tests; exclusive write lock for process-wide fd/thread leak checks.
static LEAK_CHECK_LOCK: RwLock<()> = RwLock::new(());

/// RAII wrapper over an anonymous `mmap` region registered with `userfaultfd`.
struct AnonMmap {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for AnonMmap {}
unsafe impl Sync for AnonMmap {}

impl AnonMmap {
    fn new(len: usize) -> Self {
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(
            ptr,
            libc::MAP_FAILED,
            "mmap({len}) failed: {}",
            std::io::Error::last_os_error()
        );
        Self {
            ptr: ptr.cast::<u8>(),
            len,
        }
    }

    fn as_addr(&self) -> u64 {
        self.ptr as u64
    }

    fn read_page(&self, page_idx: usize) -> Vec<u8> {
        let off = page_idx * PAGE_SIZE;
        assert!(off + PAGE_SIZE <= self.len);
        let mut out = vec![0u8; PAGE_SIZE];
        unsafe {
            ptr::copy_nonoverlapping(self.ptr.add(off), out.as_mut_ptr(), PAGE_SIZE);
        }
        out
    }

    fn madvise_dontneed_page(&self, page_idx: usize) {
        let off = page_idx * PAGE_SIZE;
        let rc = unsafe {
            libc::madvise(
                self.ptr.add(off).cast::<libc::c_void>(),
                PAGE_SIZE,
                libc::MADV_DONTNEED,
            )
        };
        assert_eq!(rc, 0, "madvise(MADV_DONTNEED) failed");
    }
}

impl Drop for AnonMmap {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
        }
    }
}

fn count_open_fds() -> usize {
    fs::read_dir("/proc/self/fd")
        .map(|rd| rd.count())
        .unwrap_or(0)
}

#[test]
fn test_probe_uffd_support_on_live_kernel() {
    let _shared = LEAK_CHECK_LOCK.read();
    let cap = probe_uffd_support();
    assert!(
        cap.privileged_ok,
        "expected root userfaultfd probe to succeed on Linux: {cap:?}"
    );
    assert!(cap.api_ioctls != 0, "expected non-zero UFFDIO_API ioctls");
    assert!(cap.supported_for_uid(0));
    if cap.unprivileged_sysctl == Some(0) {
        assert!(
            !cap.supported_for_uid(65534),
            "non-root uid=65534 must report unsupported when unprivileged_userfaultfd == 0"
        );
    }
}

#[test]
fn test_uffd_server_full_file_lazy_paging_concurrent_and_balloon_remove() {
    let _exclusive = LEAK_CHECK_LOCK.write();
    let tmp = TempDir::new().unwrap();
    let mem_path = tmp.path().join("full.mem");
    let sock_path = tmp.path().join("uffd-full.sock");

    let num_pages = 32usize;
    let p0 = fill_pattern_page(0x11, 100);
    let p5 = fill_pattern_page(0x55, 500);
    let p12 = fill_pattern_page(0xAA, 1200);
    let p31 = fill_pattern_page(0xEE, 3100);
    // Page 2 is an explicitly allocated all-zero page to exercise zero-page detection without a hole.
    let zero_page = vec![0u8; PAGE_SIZE];

    create_sparse_file(
        &mem_path,
        num_pages,
        &[
            (0, p0.clone()),
            (2, zero_page.clone()),
            (5, p5.clone()),
            (12, p12.clone()),
            (31, p31.clone()),
        ],
    );

    let fds_before = count_open_fds();
    let uffd_threads_before = count_uffd_threads();

    // When running as root with UID 65534 mapped in the active userns, verify `socket_owner` chown + 0o660.
    let sock_owner =
        if unsafe { libc::geteuid() } == 0 && common::can_chown_to_uid_gid(65534, 65534) {
            Some((65534, 65534))
        } else {
            None
        };

    let mut server = UffdServer::start_with_config(
        &sock_path,
        UffdBacking::FullFile(mem_path.clone()),
        sock_owner,
        UffdServerConfig {
            readahead_pages: 1,
            handshake_timeout: Duration::from_secs(5),
        },
    )
    .expect("start UffdServer");

    if let Some((uid, gid)) = sock_owner {
        let meta = fs::metadata(&sock_path).expect("stat uffd.sock");
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.gid(), gid);
        assert_eq!(meta.mode() & 0o777, 0o660);
    }

    let mmap = Arc::new(AnonMmap::new(num_pages * PAGE_SIZE));
    let uffd = create_userfaultfd(libc::O_CLOEXEC | libc::O_NONBLOCK).expect("create uffd");
    let _api = uffd_api_handshake(uffd.as_raw_fd(), UFFD_FEATURE_EVENT_REMOVE)
        .expect("UFFDIO_API with EVENT_REMOVE");
    uffd_register_missing(uffd.as_raw_fd(), mmap.as_addr(), mmap.len as u64)
        .expect("UFFDIO_REGISTER");

    let mapping = GuestRegionUffdMapping {
        base_host_virt_addr: mmap.as_addr(),
        size: mmap.len,
        offset: 0,
        page_size: Some(PAGE_SIZE),
        page_size_kib: Some(PAGE_SIZE),
    };
    let stream = UnixStream::connect(&sock_path).expect("connect uffd.sock");
    send_uffd_handshake(stream.as_raw_fd(), uffd.as_raw_fd(), &[mapping])
        .expect("send SCM_RIGHTS handshake");
    drop(stream);

    // Fault pages from worker threads, including concurrent faults on page 12 to exercise EEXIST.
    let m1 = Arc::clone(&mmap);
    let m2 = Arc::clone(&mmap);
    let t1 = thread::spawn(move || {
        assert_eq!(m1.read_page(0), p0);
        assert_eq!(m1.read_page(1), zero_page);
        assert_eq!(m1.read_page(2), vec![0u8; PAGE_SIZE]);
        assert_eq!(m1.read_page(5), p5);
        assert_eq!(m1.read_page(12), p12);
        assert_eq!(m1.read_page(31), p31);
    });
    let p12_clone = fill_pattern_page(0xAA, 1200);
    let t2 = thread::spawn(move || {
        assert_eq!(m2.read_page(12), p12_clone);
    });
    t1.join().unwrap();
    t2.join().unwrap();

    // Simulate virtio-balloon MADV_DONTNEED on page 5 -> UFFD_EVENT_REMOVE -> next touch reads zeroes.
    mmap.madvise_dontneed_page(5);
    let deadline = Instant::now() + Duration::from_secs(2);
    while server.metrics_snapshot().remove_events == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        server.metrics_snapshot().remove_events >= 1,
        "expected UFFD_EVENT_REMOVE to be observed"
    );
    assert_eq!(
        mmap.read_page(5),
        vec![0u8; PAGE_SIZE],
        "page after MADV_DONTNEED must fault in as zero page, not stale snapshot data"
    );

    let snap = server.metrics_snapshot();
    assert!(snap.connected);
    assert_eq!(snap.errors, 0, "unexpected UFFD errors: {snap:?}");
    assert!(
        snap.faults_served >= 6,
        "faults_served={}",
        snap.faults_served
    );
    assert!(
        snap.base_layer_hits >= 4,
        "base_layer_hits={}",
        snap.base_layer_hits
    );
    assert!(
        snap.zero_pages_served >= 3,
        "zero_pages_served={}",
        snap.zero_pages_served
    );
    assert!(snap.bytes_copied >= (4 * PAGE_SIZE) as u64);

    drop(uffd);
    drop(mmap);
    server.shutdown();
    assert!(!server.is_running());
    assert!(
        !sock_path.exists(),
        "socket file must be removed on shutdown"
    );

    assert_eq!(
        count_uffd_threads(),
        uffd_threads_before,
        "leaked stratabox-uffd OS thread after shutdown"
    );
    assert!(
        count_open_fds() <= fds_before,
        "possible fd leak: before={fds_before}, after={}",
        count_open_fds()
    );
}

#[test]
fn test_uffd_server_diff_chain_two_layers_and_readahead_boundaries() {
    let _shared = LEAK_CHECK_LOCK.read();
    let tmp = TempDir::new().unwrap();
    let base_mem = tmp.path().join("base.mem");
    let diff1_mem = tmp.path().join("diff1.mem");
    let diff2_mem = tmp.path().join("diff2.mem");
    let sock_path = tmp.path().join("uffd-diff.sock");

    // Layout across 16 pages (64 KiB):
    // - Page 0..1: base only (contiguous, exercises batch read-ahead)
    // - Page 2: base overwritten by diff1 (read-ahead from page 0 must stop before diff1)
    // - Page 3: base overwritten by diff1 and again by diff2 (newest layer wins)
    // - Page 4: sparse hole in all layers (`UFFDIO_ZEROPAGE`)
    // - Page 5: base non-zero, zeroed by diff2
    // - Page 6: hole in base, populated in diff1
    // - Page 7: hole in base and diff1, populated in diff2
    // - Pages 8..15: sparse holes
    let num_pages = 16usize;
    let base_p0 = fill_pattern_page(0x01, 1);
    let base_p1 = fill_pattern_page(0x02, 2);
    let base_p2 = fill_pattern_page(0x03, 3);
    let base_p3 = fill_pattern_page(0x04, 4);
    let base_p5 = fill_pattern_page(0x05, 5);

    let diff1_p2 = fill_pattern_page(0xD1, 201);
    let diff1_p3 = fill_pattern_page(0xD2, 301);
    let diff1_p6 = fill_pattern_page(0xD6, 601);

    let diff2_p3 = fill_pattern_page(0xF3, 302);
    let diff2_p5_zero = vec![0u8; PAGE_SIZE];
    let diff2_p7 = fill_pattern_page(0xF7, 702);

    create_sparse_file(
        &base_mem,
        num_pages,
        &[
            (0, base_p0.clone()),
            (1, base_p1.clone()),
            (2, base_p2.clone()),
            (3, base_p3.clone()),
            (5, base_p5.clone()),
        ],
    );
    create_sparse_file(
        &diff1_mem,
        num_pages,
        &[
            (2, diff1_p2.clone()),
            (3, diff1_p3.clone()),
            (6, diff1_p6.clone()),
        ],
    );
    create_sparse_file(
        &diff2_mem,
        num_pages,
        &[
            (3, diff2_p3.clone()),
            (5, diff2_p5_zero.clone()),
            (7, diff2_p7.clone()),
        ],
    );

    let mut server = UffdServer::start_with_config(
        &sock_path,
        UffdBacking::DiffChain {
            base_mem: base_mem.clone(),
            diff_mems: vec![diff1_mem.clone(), diff2_mem.clone()],
        },
        None,
        UffdServerConfig {
            readahead_pages: 4,
            handshake_timeout: Duration::from_secs(5),
        },
    )
    .expect("start UffdServer DiffChain");

    let mmap = Arc::new(AnonMmap::new(num_pages * PAGE_SIZE));
    let uffd = create_userfaultfd(libc::O_CLOEXEC | libc::O_NONBLOCK).expect("create uffd");
    let _ = uffd_api_handshake(uffd.as_raw_fd(), 0).expect("UFFDIO_API");
    uffd_register_missing(uffd.as_raw_fd(), mmap.as_addr(), mmap.len as u64)
        .expect("UFFDIO_REGISTER");

    let mapping = GuestRegionUffdMapping {
        base_host_virt_addr: mmap.as_addr(),
        size: mmap.len,
        offset: 0,
        page_size: Some(PAGE_SIZE),
        page_size_kib: Some(PAGE_SIZE),
    };
    let stream = UnixStream::connect(&sock_path).expect("connect uffd-diff.sock");
    send_uffd_handshake(stream.as_raw_fd(), uffd.as_raw_fd(), &[mapping]).unwrap();
    drop(stream);

    let m = Arc::clone(&mmap);
    let expected: Vec<Vec<u8>> = vec![
        base_p0,
        base_p1,
        diff1_p2,
        diff2_p3,
        vec![0u8; PAGE_SIZE],
        vec![0u8; PAGE_SIZE],
        diff1_p6,
        diff2_p7,
        vec![0u8; PAGE_SIZE],
    ];
    let reader = thread::spawn(move || {
        for (idx, exp) in expected.iter().enumerate() {
            let got = m.read_page(idx);
            assert_eq!(
                got,
                *exp,
                "byte mismatch on DiffChain page {idx} (got first 8 bytes {:?}, expected {:?})",
                &got[..8],
                &exp[..8]
            );
        }
    });
    reader.join().unwrap();

    let metrics = server.metrics_snapshot();
    assert!(metrics.connected);
    assert_eq!(metrics.errors, 0, "unexpected errors: {metrics:?}");
    assert!(metrics.faults_served > 0, "faults_served must be > 0");
    assert!(metrics.diff_layer_hits > 0, "diff_layer_hits must be > 0");
    assert!(metrics.base_layer_hits > 0, "base_layer_hits must be > 0");
    assert!(
        metrics.zero_pages_served > 0,
        "zero_pages_served must be > 0"
    );

    // Verify original backing files remain sparse and unmodified on disk.
    let diff2_stats = measure_sparse_mem_file(&diff2_mem).unwrap();
    assert!(
        diff2_stats.allocated_blocks_bytes < diff2_stats.logical_bytes,
        "diff2 must remain sparse on disk: {diff2_stats:?}"
    );

    drop(uffd);
    drop(mmap);
    server.shutdown();
    assert!(!server.is_running());
}

#[test]
fn test_sparse_extent_map_and_merge_diff_into_base() {
    let _shared = LEAK_CHECK_LOCK.read();
    let tmp = TempDir::new().unwrap();
    let base_mem = tmp.path().join("base.mem");
    let diff1_mem = tmp.path().join("diff1.mem");
    let diff2_mem = tmp.path().join("diff2.mem");
    let merged_mem = tmp.path().join("merged.mem");

    let num_pages = 128usize;
    let b0 = fill_pattern_page(0x10, 10);
    let b10 = fill_pattern_page(0x20, 20);
    let b120 = fill_pattern_page(0x30, 30);

    let d1_10 = fill_pattern_page(0x41, 41);
    let d1_50 = fill_pattern_page(0x51, 51);

    let d2_10 = fill_pattern_page(0x99, 99);
    let d2_100 = fill_pattern_page(0x77, 77);

    create_sparse_file(
        &base_mem,
        num_pages,
        &[(0, b0.clone()), (10, b10.clone()), (120, b120.clone())],
    );
    create_sparse_file(
        &diff1_mem,
        num_pages,
        &[(10, d1_10.clone()), (50, d1_50.clone())],
    );
    create_sparse_file(
        &diff2_mem,
        num_pages,
        &[(10, d2_10.clone()), (100, d2_100.clone())],
    );

    let base_map = SparseExtentMap::from_file(&base_mem).unwrap();
    assert_eq!(base_map.file_len(), (num_pages * PAGE_SIZE) as u64);
    assert!(base_map.contains_offset(0));
    assert!(base_map.contains_offset(10 * PAGE_SIZE as u64));
    assert!(!base_map.contains_offset(60 * PAGE_SIZE as u64));
    assert!(base_map.contains_offset(120 * PAGE_SIZE as u64));
    assert_eq!(
        base_map.next_extent_start_at_or_after(20 * PAGE_SIZE as u64),
        Some(120 * PAGE_SIZE as u64)
    );

    let diff1_stats = measure_sparse_mem_file(&diff1_mem).unwrap();
    assert_eq!(diff1_stats.logical_bytes, (num_pages * PAGE_SIZE) as u64);
    assert!(
        diff1_stats.data_bytes < diff1_stats.logical_bytes / 4,
        "expected sparse diff1: {diff1_stats:?}"
    );
    assert!(diff1_stats.extent_count >= 2);

    let chain = DiffSnapshotChain::new(&base_mem, vec![diff1_mem.clone(), diff2_mem.clone()]);
    chain.validate().unwrap();
    assert_eq!(chain.depth(), 2);
    assert!(chain.total_dirty_bytes().unwrap() > 0);

    // Mark base_mem read-only (0o444) to verify `merge_diff_into_base` keeps the output writable.
    fs::set_permissions(&base_mem, fs::Permissions::from_mode(0o444)).unwrap();

    let merge_stats = merge_diff_into_base(&base_mem, &[diff1_mem, diff2_mem], &merged_mem)
        .expect("merge_diff_into_base");
    assert_ne!(
        fs::metadata(&merged_mem).unwrap().mode() & 0o200,
        0,
        "merged snapshot output should be owner-writable even when base_mem is 0o444"
    );
    assert_eq!(merge_stats.logical_bytes, (num_pages * PAGE_SIZE) as u64);
    assert_eq!(merge_stats.layers_merged, 2);
    assert!(merge_stats.extents_overlaid >= 4);
    assert!(merge_stats.dirty_bytes_overlaid >= (4 * PAGE_SIZE) as u64);

    let merged_stats = measure_sparse_mem_file(&merged_mem).unwrap();
    assert_eq!(merged_stats.logical_bytes, (num_pages * PAGE_SIZE) as u64);
    assert!(
        merged_stats.allocated_blocks_bytes < merged_stats.logical_bytes / 2,
        "merged snapshot lost sparseness: {merged_stats:?}"
    );

    let f = File::open(&merged_mem).unwrap();
    let mut page = vec![0u8; PAGE_SIZE];
    for idx in 0..num_pages {
        f.read_exact_at(&mut page, (idx * PAGE_SIZE) as u64)
            .unwrap();
        let expected = match idx {
            0 => b0.as_slice(),
            10 => d2_10.as_slice(),
            50 => d1_50.as_slice(),
            100 => d2_100.as_slice(),
            120 => b120.as_slice(),
            _ => &[0u8; PAGE_SIZE][..],
        };
        assert_eq!(page.as_slice(), expected, "merged page {idx} mismatch");
    }
}
