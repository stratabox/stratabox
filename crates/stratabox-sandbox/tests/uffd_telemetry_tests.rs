//! Integration tests for node-wide monotonic [`UffdTelemetry`] aggregation across live and
//! retired [`UffdServer`] instances and [`LinuxSandboxRuntime`].

mod common;

use common::{
    build_erofs_image, build_ext4_image, create_sparse_file, fill_pattern_page,
    host_has_kvm_and_jailer, rpc_exec, FirecrackerHarness, PAGE_SIZE,
};
use std::fs;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::ptr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, CreateSandboxRequest, SnapshotRestoreMode};
use stratabox_proto::traits::{SandboxRuntime, SandboxSpawnSpec, UffdTelemetry};
use stratabox_sandbox::uffd::{
    create_userfaultfd, probe_uffd_support, send_uffd_handshake, uffd_api_handshake,
    uffd_register_missing, GuestRegionUffdMapping, UffdBacking, UffdMsg, UffdPagefaultArg,
    UffdRemoveArg, UffdServer, UffdServerConfig, UffdTelemetryAggregator, UFFD_EVENT_PAGEFAULT,
    UFFD_EVENT_REMOVE, UFFD_FEATURE_EVENT_REMOVE,
};
use stratabox_sandbox::{JailerMode, LinuxSandboxRuntime, SandboxRuntimeConfig};
use tempfile::TempDir;
use uuid::Uuid;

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

fn can_write_sys_fs_cgroup() -> bool {
    unsafe { libc::access(c"/sys/fs/cgroup".as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

fn try_new_host_runtime() -> Option<LinuxSandboxRuntime> {
    if !can_write_sys_fs_cgroup() {
        return None;
    }
    let cg_parent = std::path::PathBuf::from(format!(
        "/sys/fs/cgroup/stratabox-uffdt-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    ));
    let cfg = SandboxRuntimeConfig {
        edge_id: "edge-uffd-test".to_string(),
        cgroup_parent: cg_parent,
        enable_container_veth: false,
        fncall_pool_size: 1,
        warm_python_workers: 0,
        ..Default::default()
    };
    LinuxSandboxRuntime::new(cfg).ok()
}

fn create_pipe_cloexec() -> (OwnedFd, OwnedFd) {
    let mut pipe_fds = [-1i32; 2];
    let rc = unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) };
    assert_eq!(rc, 0, "pipe2 failed: {}", std::io::Error::last_os_error());
    unsafe {
        (
            OwnedFd::from_raw_fd(pipe_fds[0]),
            OwnedFd::from_raw_fd(pipe_fds[1]),
        )
    }
}

fn assert_counters_monotonic(before: &UffdTelemetry, after: &UffdTelemetry) {
    assert!(
        after.faults_served_total >= before.faults_served_total,
        "faults_served_total regressed: before={before:?}, after={after:?}"
    );
    assert!(
        after.bytes_copied_total >= before.bytes_copied_total,
        "bytes_copied_total regressed: before={before:?}, after={after:?}"
    );
    assert!(
        after.zero_pages_served_total >= before.zero_pages_served_total,
        "zero_pages_served_total regressed: before={before:?}, after={after:?}"
    );
    assert!(
        after.diff_layer_hits_total >= before.diff_layer_hits_total,
        "diff_layer_hits_total regressed: before={before:?}, after={after:?}"
    );
    assert!(
        after.base_layer_hits_total >= before.base_layer_hits_total,
        "base_layer_hits_total regressed: before={before:?}, after={after:?}"
    );
    assert!(
        after.concurrent_eexist_total >= before.concurrent_eexist_total,
        "concurrent_eexist_total regressed: before={before:?}, after={after:?}"
    );
    assert!(
        after.remove_events_total >= before.remove_events_total,
        "remove_events_total regressed: before={before:?}, after={after:?}"
    );
    assert!(
        after.eagain_retries_total >= before.eagain_retries_total,
        "eagain_retries_total regressed: before={before:?}, after={after:?}"
    );
    assert!(
        after.errors_total >= before.errors_total,
        "errors_total regressed: before={before:?}, after={after:?}"
    );
}

#[test]
fn uffd_aggregator_and_live_server_lifecycle_preserve_monotonic_totals_and_errors() {
    let tmp = TempDir::new().unwrap();
    let runtime_opt = try_new_host_runtime();
    let standalone_agg = Arc::new(UffdTelemetryAggregator::new());
    let agg: &Arc<UffdTelemetryAggregator> = match runtime_opt {
        Some(ref rt) => rt.uffd_telemetry_aggregator(),
        None => &standalone_agg,
    };
    let sample = || match runtime_opt {
        Some(ref rt) => SandboxRuntime::uffd_telemetry(rt),
        None => agg.snapshot(),
    };

    assert_eq!(sample(), UffdTelemetry::default());

    // Session 1: live UffdServer receiving SCM_RIGHTS handshake, UFFD_EVENT_REMOVE, and counters.
    let mem1 = tmp.path().join("s1.mem");
    create_sparse_file(&mem1, 4, &[]);
    let sock1 = tmp.path().join("uffd-s1.sock");
    let mut srv1 = UffdServer::start(&sock1, UffdBacking::FullFile(mem1), None)
        .expect("start UffdServer #1");
    srv1.attach_telemetry(agg);
    srv1.attach_telemetry(agg);
    assert_eq!(sample().active_sessions, 1);

    let (pipe1_r, pipe1_w) = create_pipe_cloexec();
    let base_addr: u64 = 0x7000_0000_0000;
    let mapping = GuestRegionUffdMapping {
        base_host_virt_addr: base_addr,
        size: 4 * PAGE_SIZE,
        offset: 0,
        page_size: Some(PAGE_SIZE),
        page_size_kib: Some(PAGE_SIZE),
    };
    let stream1 = UnixStream::connect(&sock1).unwrap();
    send_uffd_handshake(stream1.as_raw_fd(), pipe1_r.as_raw_fd(), &[mapping]).unwrap();
    drop(stream1);
    drop(pipe1_r);

    let mut rem_msg = UffdMsg {
        event: UFFD_EVENT_REMOVE,
        ..Default::default()
    };
    rem_msg.arg.remove = UffdRemoveArg {
        start: base_addr,
        end: base_addr + (2 * PAGE_SIZE as u64),
    };
    for _ in 0..2 {
        let written = unsafe {
            libc::write(
                pipe1_w.as_raw_fd(),
                (&rem_msg as *const UffdMsg).cast::<libc::c_void>(),
                size_of::<UffdMsg>(),
            )
        };
        assert_eq!(written, size_of::<UffdMsg>() as isize);
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while sample().remove_events_total < 2 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(sample().remove_events_total, 2);

    let m1 = srv1.metrics();
    m1.faults_served.store(14, Ordering::Relaxed);
    m1.bytes_copied
        .store((10 * PAGE_SIZE) as u64, Ordering::Relaxed);
    m1.zero_pages_served.store(4, Ordering::Relaxed);
    m1.diff_layer_hits.store(3, Ordering::Relaxed);
    m1.base_layer_hits.store(7, Ordering::Relaxed);
    m1.concurrent_eexist.store(1, Ordering::Relaxed);
    m1.eagain_retries.store(2, Ordering::Relaxed);

    let t1 = sample();
    assert_eq!(t1.active_sessions, 1);
    assert_eq!(t1.faults_served_total, 14);
    assert_eq!(t1.bytes_copied_total, (10 * PAGE_SIZE) as u64);
    assert_eq!(t1.zero_pages_served_total, 4);
    assert_eq!(t1.diff_layer_hits_total, 3);
    assert_eq!(t1.base_layer_hits_total, 7);
    assert_eq!(t1.concurrent_eexist_total, 1);
    assert_eq!(t1.remove_events_total, 2);
    assert_eq!(t1.eagain_retries_total, 2);
    assert_eq!(t1.errors_total, 0);

    // Session 2: concurrent server experiencing an out-of-bounds fault so its thread exits early.
    let mem2 = tmp.path().join("s2.mem");
    create_sparse_file(&mem2, 2, &[]);
    let sock2 = tmp.path().join("uffd-s2.sock");
    let mut srv2 = UffdServer::start(&sock2, UffdBacking::FullFile(mem2), None)
        .expect("start UffdServer #2");
    srv2.attach_telemetry(agg);
    assert_eq!(sample().active_sessions, 2);

    let (pipe2_r, pipe2_w) = create_pipe_cloexec();
    let small_mapping = GuestRegionUffdMapping {
        base_host_virt_addr: base_addr,
        size: PAGE_SIZE,
        offset: 0,
        page_size: Some(PAGE_SIZE),
        page_size_kib: Some(PAGE_SIZE),
    };
    let stream2 = UnixStream::connect(&sock2).unwrap();
    send_uffd_handshake(stream2.as_raw_fd(), pipe2_r.as_raw_fd(), &[small_mapping]).unwrap();
    drop(stream2);
    drop(pipe2_r);

    let mut oob_msg = UffdMsg {
        event: UFFD_EVENT_PAGEFAULT,
        ..Default::default()
    };
    oob_msg.arg.pagefault = UffdPagefaultArg {
        flags: 0,
        address: base_addr + (8 * PAGE_SIZE as u64),
        ptid: 1,
        _pad: 0,
    };
    let written = unsafe {
        libc::write(
            pipe2_w.as_raw_fd(),
            (&oob_msg as *const UffdMsg).cast::<libc::c_void>(),
            size_of::<UffdMsg>(),
        )
    };
    assert_eq!(written, size_of::<UffdMsg>() as isize);

    let deadline = Instant::now() + Duration::from_secs(3);
    while srv2.is_running() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!srv2.is_running());

    // Session 2 thread exited before shutdown(): active_sessions drops from 2 to 1, errors_total == 1.
    let t_after_oob = sample();
    assert_eq!(t_after_oob.active_sessions, 1);
    assert_eq!(t_after_oob.errors_total, 1);
    assert_counters_monotonic(&t1, &t_after_oob);

    // Shut down session 1 explicitly and drop session 2: active_sessions -> 0, zero double-count.
    drop(pipe1_w);
    srv1.shutdown();
    let t_after_srv1 = sample();
    assert_eq!(t_after_srv1.active_sessions, 0);
    assert_eq!(t_after_srv1.faults_served_total, 14);
    assert_eq!(t_after_srv1.errors_total, 1);

    drop(pipe2_w);
    drop(srv2);
    let t_final = sample();
    assert_eq!(
        t_final,
        UffdTelemetry {
            active_sessions: 0,
            faults_served_total: 14,
            bytes_copied_total: (10 * PAGE_SIZE) as u64,
            zero_pages_served_total: 4,
            diff_layer_hits_total: 3,
            base_layer_hits_total: 7,
            concurrent_eexist_total: 1,
            remove_events_total: 2,
            eagain_retries_total: 2,
            errors_total: 1,
        }
    );
}

#[test]
fn runtime_uffd_telemetry_tracks_live_diff_chain_faults_and_retires_monotonically() {
    if !probe_uffd_support().privileged_ok {
        eprintln!("skipping live userfaultfd paging test: kernel userfaultfd unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let runtime_opt = try_new_host_runtime();
    let standalone_agg = Arc::new(UffdTelemetryAggregator::new());
    let agg: &Arc<UffdTelemetryAggregator> = match runtime_opt {
        Some(ref rt) => rt.uffd_telemetry_aggregator(),
        None => &standalone_agg,
    };
    let sample = || match runtime_opt {
        Some(ref rt) => SandboxRuntime::uffd_telemetry(rt),
        None => agg.snapshot(),
    };

    assert_eq!(sample(), UffdTelemetry::default());

    let base_mem = tmp.path().join("s1_base.mem");
    let diff_mem = tmp.path().join("s1_diff.mem");
    let sock1 = tmp.path().join("uffd-s1.sock");

    let num_pages = 8usize;
    let p0_base = fill_pattern_page(0x10, 10);
    let p1_base = fill_pattern_page(0x20, 20);
    let p1_diff = fill_pattern_page(0xD1, 210);
    let p2_zero = vec![0u8; PAGE_SIZE];

    create_sparse_file(
        &base_mem,
        num_pages,
        &[(0, p0_base.clone()), (1, p1_base), (2, p2_zero)],
    );
    create_sparse_file(&diff_mem, num_pages, &[(1, p1_diff.clone())]);

    let mut server1 = UffdServer::start_with_config(
        &sock1,
        UffdBacking::DiffChain {
            base_mem,
            diff_mems: vec![diff_mem],
        },
        None,
        UffdServerConfig {
            readahead_pages: 1,
            handshake_timeout: Duration::from_secs(5),
        },
    )
    .expect("start UffdServer #1");
    server1.attach_telemetry(agg);
    assert_eq!(sample().active_sessions, 1);

    let mmap1 = Arc::new(AnonMmap::new(num_pages * PAGE_SIZE));
    let uffd1 = create_userfaultfd(libc::O_CLOEXEC | libc::O_NONBLOCK).expect("create uffd #1");
    let _ = uffd_api_handshake(uffd1.as_raw_fd(), UFFD_FEATURE_EVENT_REMOVE)
        .expect("UFFDIO_API #1");
    uffd_register_missing(uffd1.as_raw_fd(), mmap1.as_addr(), mmap1.len as u64)
        .expect("UFFDIO_REGISTER #1");

    let mapping1 = GuestRegionUffdMapping {
        base_host_virt_addr: mmap1.as_addr(),
        size: mmap1.len,
        offset: 0,
        page_size: Some(PAGE_SIZE),
        page_size_kib: Some(PAGE_SIZE),
    };
    let stream1 = UnixStream::connect(&sock1).expect("connect uffd-s1.sock");
    send_uffd_handshake(stream1.as_raw_fd(), uffd1.as_raw_fd(), &[mapping1]).unwrap();
    drop(stream1);

    let m1_a = Arc::clone(&mmap1);
    let reader1 = thread::spawn(move || {
        assert_eq!(m1_a.read_page(0), p0_base);
        assert_eq!(m1_a.read_page(1), p1_diff);
        assert_eq!(m1_a.read_page(2), vec![0u8; PAGE_SIZE]);
        assert_eq!(m1_a.read_page(3), vec![0u8; PAGE_SIZE]);
    });
    reader1.join().unwrap();

    mmap1.madvise_dontneed_page(0);
    let deadline = Instant::now() + Duration::from_secs(2);
    while sample().remove_events_total == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(mmap1.read_page(0), vec![0u8; PAGE_SIZE]);

    let t_live1 = sample();
    assert_eq!(t_live1.active_sessions, 1);
    assert!(t_live1.faults_served_total >= 5, "t_live1={t_live1:?}");
    assert!(
        t_live1.bytes_copied_total >= (2 * PAGE_SIZE) as u64,
        "t_live1={t_live1:?}"
    );
    assert!(t_live1.zero_pages_served_total >= 3, "t_live1={t_live1:?}");
    assert!(t_live1.diff_layer_hits_total >= 1, "t_live1={t_live1:?}");
    assert!(t_live1.base_layer_hits_total >= 1, "t_live1={t_live1:?}");
    assert!(t_live1.remove_events_total >= 1, "t_live1={t_live1:?}");
    assert_eq!(t_live1.errors_total, 0);

    let full2_mem = tmp.path().join("s2_full.mem");
    let sock2 = tmp.path().join("uffd-s2.sock");
    let s2_p0 = fill_pattern_page(0x77, 700);
    let s2_p1 = fill_pattern_page(0x88, 800);
    create_sparse_file(&full2_mem, 4, &[(0, s2_p0.clone()), (1, s2_p1.clone())]);

    let mut server2 = UffdServer::start_with_config(
        &sock2,
        UffdBacking::FullFile(full2_mem),
        None,
        UffdServerConfig {
            readahead_pages: 1,
            handshake_timeout: Duration::from_secs(5),
        },
    )
    .expect("start UffdServer #2");
    server2.attach_telemetry(agg);

    let mmap2 = Arc::new(AnonMmap::new(4 * PAGE_SIZE));
    let uffd2 = create_userfaultfd(libc::O_CLOEXEC | libc::O_NONBLOCK).expect("create uffd #2");
    let _ = uffd_api_handshake(uffd2.as_raw_fd(), 0).expect("UFFDIO_API #2");
    uffd_register_missing(uffd2.as_raw_fd(), mmap2.as_addr(), mmap2.len as u64)
        .expect("UFFDIO_REGISTER #2");

    let mapping2 = GuestRegionUffdMapping {
        base_host_virt_addr: mmap2.as_addr(),
        size: mmap2.len,
        offset: 0,
        page_size: Some(PAGE_SIZE),
        page_size_kib: Some(PAGE_SIZE),
    };
    let stream2 = UnixStream::connect(&sock2).expect("connect uffd-s2.sock");
    send_uffd_handshake(stream2.as_raw_fd(), uffd2.as_raw_fd(), &[mapping2]).unwrap();
    drop(stream2);

    let m2_a = Arc::clone(&mmap2);
    let reader2 = thread::spawn(move || {
        assert_eq!(m2_a.read_page(0), s2_p0);
        assert_eq!(m2_a.read_page(1), s2_p1);
        assert_eq!(m2_a.read_page(2), vec![0u8; PAGE_SIZE]);
    });
    reader2.join().unwrap();

    let t_both = sample();
    assert_eq!(t_both.active_sessions, 2);
    assert_counters_monotonic(&t_live1, &t_both);
    assert!(t_both.faults_served_total >= t_live1.faults_served_total + 3);
    assert!(t_both.base_layer_hits_total >= t_live1.base_layer_hits_total + 2);
    assert!(t_both.zero_pages_served_total > t_live1.zero_pages_served_total);

    let final_s1 = server1.metrics_snapshot();
    let final_s2 = server2.metrics_snapshot();

    drop(uffd1);
    drop(mmap1);
    server1.shutdown();

    let t_after_stop1 = sample();
    assert_eq!(t_after_stop1.active_sessions, 1);
    assert_counters_monotonic(&t_both, &t_after_stop1);
    assert_eq!(t_after_stop1.faults_served_total, t_both.faults_served_total);

    drop(uffd2);
    drop(mmap2);
    drop(server2);

    let t_after_drop2 = sample();
    assert_eq!(
        t_after_drop2,
        UffdTelemetry {
            active_sessions: 0,
            faults_served_total: final_s1.faults_served + final_s2.faults_served,
            bytes_copied_total: final_s1.bytes_copied + final_s2.bytes_copied,
            zero_pages_served_total: final_s1.zero_pages_served + final_s2.zero_pages_served,
            diff_layer_hits_total: final_s1.diff_layer_hits + final_s2.diff_layer_hits,
            base_layer_hits_total: final_s1.base_layer_hits + final_s2.base_layer_hits,
            concurrent_eexist_total: final_s1.concurrent_eexist + final_s2.concurrent_eexist,
            remove_events_total: final_s1.remove_events + final_s2.remove_events,
            eagain_retries_total: final_s1.eagain_retries + final_s2.eagain_retries,
            errors_total: final_s1.errors + final_s2.errors,
        }
    );
}

#[tokio::test]
async fn firecracker_microvm_pause_resume_stop_maintains_monotonic_uffd_telemetry() {
    if !host_has_kvm_and_jailer()
        || !probe_uffd_support().privileged_ok
        || !can_write_sys_fs_cgroup()
    {
        eprintln!(
            "skipping Firecracker UFFD telemetry E2E test: KVM/firecracker/userfaultfd/cgroupfs unavailable"
        );
        return;
    }

    let harness = FirecrackerHarness::new(JailerMode::Required, true, true);
    let layers_dir = harness.temp_dir.path().join("layers");
    let erofs_src = layers_dir.join("base_src");
    fs::create_dir_all(erofs_src.join("etc")).unwrap();
    fs::write(erofs_src.join("etc/marker.txt"), "UFFD_TELEMETRY_E2E\n").unwrap();
    let base_erofs = layers_dir.join("base.erofs");
    build_erofs_image(&erofs_src, &base_erofs);

    let rw_disk = layers_dir.join("rw.ext4");
    build_ext4_image(&rw_disk, 16);

    let id = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let (mut rootfs, rt_dir) = harness.prepare_bare_rootfs(&id);
    rootfs.pmem_layer_files = vec![base_erofs];
    rootfs.writable_block_dev = Some(rw_disk);

    let spawned = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: rt_dir,
            },
            &rootfs,
        )
        .await
        .expect("spawn Firecracker MicroVM");

    assert_eq!(harness.runtime.uffd_telemetry().active_sessions, 0);

    let seed = rpc_exec(
        &harness.runtime,
        &id,
        &spawned.aether_endpoint,
        "echo GEN1_PAYLOAD > /tmp/uffd_gen1.txt && cat /etc/marker.txt",
    )
    .await;
    assert_eq!(seed.exit_code, 0);

    harness.runtime.pause(&id).await.expect("pause #1");
    assert_eq!(harness.runtime.uffd_telemetry().active_sessions, 0);

    harness
        .runtime
        .resume_with_mode(&id, SnapshotRestoreMode::Uffd)
        .await
        .expect("resume #1 in Uffd mode");

    let read1 = rpc_exec(
        &harness.runtime,
        &id,
        &spawned.aether_endpoint,
        "cat /tmp/uffd_gen1.txt && echo GEN2_DIFF > /tmp/uffd_gen2.txt",
    )
    .await;
    assert_eq!(read1.exit_code, 0);
    assert!(read1.stdout.contains("GEN1_PAYLOAD"));

    let t_run1 = SandboxRuntime::uffd_telemetry(&*harness.runtime);
    assert_eq!(t_run1.active_sessions, 1);
    assert!(t_run1.faults_served_total > 0, "t_run1={t_run1:?}");
    assert!(t_run1.bytes_copied_total > 0, "t_run1={t_run1:?}");

    harness.runtime.pause(&id).await.expect("pause #2");
    let t_paused2 = SandboxRuntime::uffd_telemetry(&*harness.runtime);
    assert_eq!(t_paused2.active_sessions, 0);
    assert_counters_monotonic(&t_run1, &t_paused2);

    harness
        .runtime
        .resume_with_mode(&id, SnapshotRestoreMode::Uffd)
        .await
        .expect("resume #2 in Uffd mode");
    let read2 = rpc_exec(
        &harness.runtime,
        &id,
        &spawned.aether_endpoint,
        "cat /tmp/uffd_gen2.txt",
    )
    .await;
    assert_eq!(read2.exit_code, 0);
    assert!(read2.stdout.contains("GEN2_DIFF"));

    let t_run2 = SandboxRuntime::uffd_telemetry(&*harness.runtime);
    assert_eq!(t_run2.active_sessions, 1);
    assert_counters_monotonic(&t_paused2, &t_run2);
    assert!(t_run2.faults_served_total > t_paused2.faults_served_total);

    harness.runtime.stop(&id).await.expect("stop MicroVM");
    let t_stopped = SandboxRuntime::uffd_telemetry(&*harness.runtime);
    assert_eq!(t_stopped.active_sessions, 0);
    assert_counters_monotonic(&t_run2, &t_stopped);
}
