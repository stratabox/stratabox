use super::LinuxSandboxRuntime;
use crate::cgroup::CgroupManager;
use crate::common::proc_fs::create_pipe_cloexec;
use crate::fncall::{probe_nvidia_gpu_inventory, FnCallPool, GpuDeviceAllocator};
use crate::uffd::{
    send_uffd_handshake, GuestRegionUffdMapping, UffdBacking, UffdMsg, UffdRemoveArg, UffdServer,
    UffdTelemetryAggregator, UFFD_EVENT_REMOVE,
};
use crate::SandboxRuntimeConfig;
use dashmap::DashMap;
use parking_lot::RwLock;
use std::fs;
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::traits::SandboxRuntime;
use stratabox_proto::UffdTelemetry;
use uuid::Uuid;

fn build_unprivileged_runtime_for_uffd_test(cgroup_parent: PathBuf) -> LinuxSandboxRuntime {
    let cfg = SandboxRuntimeConfig {
        edge_id: "edge-uffd-unit".into(),
        cgroup_parent: cgroup_parent.clone(),
        enable_container_veth: false,
        ..Default::default()
    };
    let fncall_pool =
        Arc::new(FnCallPool::new_unprivileged_for_test(1, "edge-uffd-unit", None).unwrap());
    LinuxSandboxRuntime {
        config: cfg,
        cgroup_mgr: CgroupManager::new_noop_for_test(cgroup_parent),
        gpu_allocator: Arc::new(GpuDeviceAllocator::from_inventory(
            probe_nvidia_gpu_inventory(),
        )),
        fncall_pool,
        snapshot_store_dir: std::env::temp_dir()
            .join(format!("sbx-uffd-snaps-{}", Uuid::new_v4().simple())),
        ephemeral_snapshot_store: true,
        remote_snapshot_store: RwLock::new(None),
        materializing_snapshots: Arc::new(DashMap::new()),
        vm_image_allowlist_override: RwLock::new(None),
        preserve_sandboxes_on_drop: AtomicBool::new(false),
        uffd_telemetry: Arc::new(UffdTelemetryAggregator::new()),
        sandboxes: DashMap::new(),
    }
}

#[test]
fn linux_runtime_uffd_telemetry_tracks_live_servers_and_preserves_monotonic_totals_on_stop() {
    const PAGE: usize = 4096;
    let temp = tempfile::tempdir().unwrap();
    let rt = build_unprivileged_runtime_for_uffd_test(temp.path().join("cgroups"));
    assert_eq!(SandboxRuntime::uffd_telemetry(&rt), UffdTelemetry::default());

    let mem1 = temp.path().join("s1.mem");
    let mem2 = temp.path().join("s2.mem");
    fs::File::create(&mem1)
        .unwrap()
        .set_len((4 * PAGE) as u64)
        .unwrap();
    fs::File::create(&mem2)
        .unwrap()
        .set_len((4 * PAGE) as u64)
        .unwrap();

    let sock1 = temp.path().join("uffd-rt-1.sock");
    let mut srv1 = UffdServer::start(&sock1, UffdBacking::FullFile(mem1), None).unwrap();
    srv1.attach_telemetry(rt.uffd_telemetry_aggregator());
    srv1.attach_telemetry(rt.uffd_telemetry_aggregator());
    assert_eq!(SandboxRuntime::uffd_telemetry(&rt).active_sessions, 1);

    // Complete SCM_RIGHTS handshake over Unix socket and stream a live UFFD_EVENT_REMOVE.
    let (pipe_r, pipe_w) = create_pipe_cloexec().unwrap();
    let base_addr: u64 = 0x7100_0000_0000;
    let mapping = GuestRegionUffdMapping {
        base_host_virt_addr: base_addr,
        size: 4 * PAGE,
        offset: 0,
        page_size: Some(PAGE),
        page_size_kib: Some(PAGE),
    };
    let stream = UnixStream::connect(&sock1).unwrap();
    send_uffd_handshake(stream.as_raw_fd(), pipe_r.as_raw_fd(), &[mapping]).unwrap();
    drop(stream);
    drop(pipe_r);

    let mut rem_msg = UffdMsg {
        event: UFFD_EVENT_REMOVE,
        ..Default::default()
    };
    rem_msg.arg.remove = UffdRemoveArg {
        start: base_addr,
        end: base_addr + PAGE as u64,
    };
    let written = unsafe {
        libc::write(
            pipe_w.as_raw_fd(),
            (&rem_msg as *const UffdMsg).cast::<libc::c_void>(),
            size_of::<UffdMsg>(),
        )
    };
    assert_eq!(written, size_of::<UffdMsg>() as isize);

    let deadline = Instant::now() + Duration::from_secs(2);
    while SandboxRuntime::uffd_telemetry(&rt).remove_events_total == 0 && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }

    let m1 = srv1.metrics();
    m1.faults_served.store(9, Ordering::Relaxed);
    m1.bytes_copied.store((5 * PAGE) as u64, Ordering::Relaxed);
    m1.zero_pages_served.store(3, Ordering::Relaxed);
    m1.diff_layer_hits.store(2, Ordering::Relaxed);
    m1.base_layer_hits.store(3, Ordering::Relaxed);
    m1.concurrent_eexist.store(1, Ordering::Relaxed);
    m1.eagain_retries.store(4, Ordering::Relaxed);

    let live1 = SandboxRuntime::uffd_telemetry(&rt);
    assert_eq!(live1.active_sessions, 1);
    assert_eq!(live1.faults_served_total, 9);
    assert_eq!(live1.bytes_copied_total, (5 * PAGE) as u64);
    assert_eq!(live1.zero_pages_served_total, 3);
    assert_eq!(live1.diff_layer_hits_total, 2);
    assert_eq!(live1.base_layer_hits_total, 3);
    assert_eq!(live1.concurrent_eexist_total, 1);
    assert_eq!(live1.remove_events_total, 1);
    assert_eq!(live1.eagain_retries_total, 4);
    assert_eq!(live1.errors_total, 0);

    let sock2 = temp.path().join("uffd-rt-2.sock");
    let mut srv2 = UffdServer::start(&sock2, UffdBacking::FullFile(mem2), None).unwrap();
    srv2.attach_telemetry(rt.uffd_telemetry_aggregator());
    srv2.metrics().faults_served.store(4, Ordering::Relaxed);
    srv2.metrics()
        .bytes_copied
        .store((3 * PAGE) as u64, Ordering::Relaxed);
    srv2.metrics().zero_pages_served.store(1, Ordering::Relaxed);
    srv2.metrics().base_layer_hits.store(3, Ordering::Relaxed);

    let both = SandboxRuntime::uffd_telemetry(&rt);
    assert_eq!(both.active_sessions, 2);
    assert_eq!(both.faults_served_total, 13);
    assert_eq!(both.bytes_copied_total, (8 * PAGE) as u64);
    assert_eq!(both.zero_pages_served_total, 4);
    assert_eq!(both.base_layer_hits_total, 6);

    drop(pipe_w);
    srv1.shutdown();
    let after1 = SandboxRuntime::uffd_telemetry(&rt);
    assert_eq!(after1.active_sessions, 1);
    assert_eq!(after1.faults_served_total, 13);
    assert_eq!(after1.bytes_copied_total, (8 * PAGE) as u64);
    assert_eq!(after1.remove_events_total, 1);

    drop(srv2);
    let after2 = SandboxRuntime::uffd_telemetry(&rt);
    assert_eq!(
        after2,
        UffdTelemetry {
            active_sessions: 0,
            faults_served_total: 13,
            bytes_copied_total: (8 * PAGE) as u64,
            zero_pages_served_total: 4,
            diff_layer_hits_total: 2,
            base_layer_hits_total: 6,
            concurrent_eexist_total: 1,
            remove_events_total: 1,
            eagain_retries_total: 4,
            errors_total: 0,
        }
    );
}
