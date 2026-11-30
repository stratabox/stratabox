//! Node-local admission controller and RAII slot/memory reservation guards.
//!
//! Capacity is validated and reserved synchronously under `counters` before awaiting rootfs
//! preparation or runtime spawn. `SandboxReservationGuard` and `FnCallReservationGuard` refund
//! uncommitted reservations on drop if provisioning fails or the request future is cancelled.

use crate::config::HostWatermarkThresholds;
use crate::host_probe::HostResourceProbe;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use stratabox_proto::{
    ApiError, ApiResult, BackendKind, CreateSandboxRequest, FnCallInvokeRequest, GpuMode,
};

/// Group key `(backend, project_id, task_id)` for in-flight stateless `FnCall` invocations.
pub(crate) type FnCallGroupKey = (BackendKind, String, Option<String>);

#[derive(Debug, Default)]
struct AdmissionCounters {
    active_sandboxes: u32,
    reserved_memory_mb: u64,
    reserved_vcpus: u32,
    active_fncalls: u32,
    fncall_groups: BTreeMap<FnCallGroupKey, u32>,
}

/// Snapshot of cumulative node-local admission rejections grouped by reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdmissionRejectionSnapshot {
    pub slot: u64,
    pub mem: u64,
    pub host_mem: u64,
    pub host_swap: u64,
    pub host_disk: u64,
    pub host_inode: u64,
    pub host_cpu: u64,
    pub unsupported_backend: u64,
    pub missing_hardware_tag: u64,
}

#[derive(Debug, Default)]
struct AdmissionRejectionCounters {
    slot: AtomicU64,
    mem: AtomicU64,
    host_mem: AtomicU64,
    host_swap: AtomicU64,
    host_disk: AtomicU64,
    host_inode: AtomicU64,
    host_cpu: AtomicU64,
    unsupported_backend: AtomicU64,
    missing_hardware_tag: AtomicU64,
}

impl AdmissionRejectionCounters {
    fn snapshot(&self) -> AdmissionRejectionSnapshot {
        AdmissionRejectionSnapshot {
            slot: self.slot.load(Ordering::Relaxed),
            mem: self.mem.load(Ordering::Relaxed),
            host_mem: self.host_mem.load(Ordering::Relaxed),
            host_swap: self.host_swap.load(Ordering::Relaxed),
            host_disk: self.host_disk.load(Ordering::Relaxed),
            host_inode: self.host_inode.load(Ordering::Relaxed),
            host_cpu: self.host_cpu.load(Ordering::Relaxed),
            unsupported_backend: self.unsupported_backend.load(Ordering::Relaxed),
            missing_hardware_tag: self.missing_hardware_tag.load(Ordering::Relaxed),
        }
    }
}

/// Thread-safe node-local admission authority.
pub struct AdmissionController {
    edge_id: String,
    supported_backends: Vec<BackendKind>,
    hardware_tags: Vec<String>,
    max_sandboxes: u32,
    memory_capacity_mb: u64,
    host_probe: Option<Arc<dyn HostResourceProbe>>,
    host_thresholds: HostWatermarkThresholds,
    counters: Mutex<AdmissionCounters>,
    rejections: AdmissionRejectionCounters,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionSnapshot {
    pub active_sandboxes: u32,
    pub reserved_memory_mb: u64,
    pub reserved_vcpus: u32,
    pub active_fncalls: u32,
}

impl AdmissionController {
    pub fn new(
        edge_id: String,
        supported_backends: Vec<BackendKind>,
        hardware_tags: Vec<String>,
        max_sandboxes: u32,
        memory_capacity_mb: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            edge_id,
            supported_backends,
            hardware_tags,
            max_sandboxes,
            memory_capacity_mb,
            host_probe: None,
            host_thresholds: HostWatermarkThresholds::disabled(),
            counters: Mutex::new(AdmissionCounters::default()),
            rejections: AdmissionRejectionCounters::default(),
        })
    }

    /// Construct an `AdmissionController` armed with a live [`HostResourceProbe`] and watermark thresholds.
    pub fn with_host_watermarks(
        edge_id: String,
        supported_backends: Vec<BackendKind>,
        hardware_tags: Vec<String>,
        max_sandboxes: u32,
        memory_capacity_mb: u64,
        host_probe: Arc<dyn HostResourceProbe>,
        host_thresholds: HostWatermarkThresholds,
    ) -> Arc<Self> {
        Arc::new(Self {
            edge_id,
            supported_backends,
            hardware_tags,
            max_sandboxes,
            memory_capacity_mb,
            host_probe: Some(host_probe),
            host_thresholds,
            counters: Mutex::new(AdmissionCounters::default()),
            rejections: AdmissionRejectionCounters::default(),
        })
    }

    pub fn supported_backends(&self) -> &[BackendKind] {
        &self.supported_backends
    }

    pub fn hardware_tags(&self) -> &[String] {
        &self.hardware_tags
    }

    pub fn snapshot(&self) -> AdmissionSnapshot {
        let c = self.counters.lock();
        AdmissionSnapshot {
            active_sandboxes: c.active_sandboxes,
            reserved_memory_mb: c.reserved_memory_mb,
            reserved_vcpus: c.reserved_vcpus,
            active_fncalls: c.active_fncalls,
        }
    }

    pub fn rejection_snapshot(&self) -> AdmissionRejectionSnapshot {
        self.rejections.snapshot()
    }

    pub(crate) fn fncall_group_counts(&self) -> Vec<(FnCallGroupKey, u32)> {
        let c = self.counters.lock();
        c.fncall_groups
            .iter()
            .filter(|(_, &count)| count > 0)
            .map(|(k, &count)| (k.clone(), count))
            .collect()
    }

    /// Evaluate host resource watermarks and return `503 RESOURCE_EXHAUSTED` if memory, swap,
    /// disk, inode, or CPU crosses configured safety thresholds.
    fn check_host_watermarks(&self) -> ApiResult<()> {
        let Some(ref probe) = self.host_probe else {
            return Ok(());
        };
        let host = probe.sample();
        let t = self.host_thresholds;

        if t.min_host_mem_available_mb > 0
            && host.mem_total_mb > 0
            && host.mem_available_mb < t.min_host_mem_available_mb
        {
            self.rejections.host_mem.fetch_add(1, Ordering::Relaxed);
            let msg = format!(
                "edge '{}' host memory watermark exceeded: MemAvailable {} MiB < minimum {} MiB (total {} MiB)",
                self.edge_id, host.mem_available_mb, t.min_host_mem_available_mb, host.mem_total_mb
            );
            tracing::warn!(edge_id = %self.edge_id, reason = "host_mem", %msg);
            return Err(ApiError::resource_exhausted(msg).with_edge_id(&self.edge_id));
        }

        if t.min_host_swap_free_pct > 0.0 && host.swap_total_mb > 0 {
            let swap_free_pct = (host.swap_free_mb as f64 / host.swap_total_mb as f64) * 100.0;
            if swap_free_pct < t.min_host_swap_free_pct {
                self.rejections.host_swap.fetch_add(1, Ordering::Relaxed);
                let msg = format!(
                    "edge '{}' host swap watermark exceeded: SwapFree {:.1}% ({}/{} MiB) < minimum {:.1}%",
                    self.edge_id,
                    swap_free_pct,
                    host.swap_free_mb,
                    host.swap_total_mb,
                    t.min_host_swap_free_pct
                );
                tracing::warn!(edge_id = %self.edge_id, reason = "host_swap", %msg);
                return Err(ApiError::resource_exhausted(msg).with_edge_id(&self.edge_id));
            }
        }

        if t.min_host_disk_available_mb > 0
            && host.disk_total_mb > 0
            && host.disk_available_mb < t.min_host_disk_available_mb
        {
            self.rejections.host_disk.fetch_add(1, Ordering::Relaxed);
            let msg = format!(
                "edge '{}' host disk watermark exceeded: DiskAvailable {} MiB < minimum {} MiB (total {} MiB)",
                self.edge_id, host.disk_available_mb, t.min_host_disk_available_mb, host.disk_total_mb
            );
            tracing::warn!(edge_id = %self.edge_id, reason = "host_disk", %msg);
            return Err(ApiError::resource_exhausted(msg).with_edge_id(&self.edge_id));
        }

        if t.min_host_inode_free_pct > 0.0
            && host.disk_total_mb > 0
            && host.inode_free_pct < t.min_host_inode_free_pct
        {
            self.rejections.host_inode.fetch_add(1, Ordering::Relaxed);
            let msg = format!(
                "edge '{}' host inode watermark exceeded: inode_free_pct {:.2}% < minimum {:.2}%",
                self.edge_id, host.inode_free_pct, t.min_host_inode_free_pct
            );
            tracing::warn!(edge_id = %self.edge_id, reason = "host_inode", %msg);
            return Err(ApiError::resource_exhausted(msg).with_edge_id(&self.edge_id));
        }

        if t.max_host_cpu_utilization > 0.0
            && t.max_host_cpu_utilization < 1.0
            && host.host_cpu_utilization > t.max_host_cpu_utilization
        {
            self.rejections.host_cpu.fetch_add(1, Ordering::Relaxed);
            let msg = format!(
                "edge '{}' host CPU watermark exceeded: cpu_utilization {:.3} > maximum {:.3}",
                self.edge_id, host.host_cpu_utilization, t.max_host_cpu_utilization
            );
            tracing::warn!(edge_id = %self.edge_id, reason = "host_cpu", %msg);
            return Err(ApiError::resource_exhausted(msg).with_edge_id(&self.edge_id));
        }

        Ok(())
    }

    /// Atomically check capability, host watermarks, and capacity headroom, reserving `(1 slot, req.memory_limit_mb)`.
    ///
    /// Returns `503 RESOURCE_EXHAUSTED` with `edge_id` populated on any mismatch or overload so
    /// `ApiServer` excludes this node and retries placement on another edge.
    pub(crate) fn try_admit_sandbox(
        self: &Arc<Self>,
        req: &CreateSandboxRequest,
    ) -> ApiResult<SandboxReservationGuard> {
        if !self.supported_backends.contains(&req.backend) {
            self.rejections
                .unsupported_backend
                .fetch_add(1, Ordering::Relaxed);
            return Err(ApiError::resource_exhausted(format!(
                "backend '{}' is not supported on edge '{}'",
                req.backend, self.edge_id
            ))
            .with_edge_id(&self.edge_id));
        }

        for tag in &req.hardware_tags {
            if !self.hardware_tags.iter().any(|t| t == tag) {
                self.rejections
                    .missing_hardware_tag
                    .fetch_add(1, Ordering::Relaxed);
                return Err(ApiError::resource_exhausted(format!(
                    "hardware tag '{}' is not supported on edge '{}'",
                    tag, self.edge_id
                ))
                .with_edge_id(&self.edge_id));
            }
        }

        self.check_host_watermarks()?;

        let mut c = self.counters.lock();
        if c.active_sandboxes >= self.max_sandboxes {
            self.rejections.slot.fetch_add(1, Ordering::Relaxed);
            return Err(ApiError::resource_exhausted(format!(
                "edge '{}' active sandboxes ({}/{}) at capacity",
                self.edge_id, c.active_sandboxes, self.max_sandboxes
            ))
            .with_edge_id(&self.edge_id));
        }

        let next_mem = c.reserved_memory_mb.saturating_add(req.memory_limit_mb);
        if next_mem > self.memory_capacity_mb {
            self.rejections.mem.fetch_add(1, Ordering::Relaxed);
            return Err(ApiError::resource_exhausted(format!(
                "edge '{}' memory capacity exhausted: requested {} MiB, reserved {}/{} MiB",
                self.edge_id, req.memory_limit_mb, c.reserved_memory_mb, self.memory_capacity_mb
            ))
            .with_edge_id(&self.edge_id));
        }

        let vcpus = req.effective_cpu_cores_ceil();
        c.active_sandboxes += 1;
        c.reserved_memory_mb = next_mem;
        c.reserved_vcpus = c.reserved_vcpus.saturating_add(vcpus);

        Ok(SandboxReservationGuard {
            controller: Arc::clone(self),
            memory_mb: req.memory_limit_mb,
            vcpus,
            committed: false,
        })
    }

    /// Re-reserve `(1 slot, req.memory_limit_mb, vcpus)` for an already-running or paused sandbox
    /// re-adopted during `EdgeDaemon::recover_sandboxes` (bypassing transient host CPU/RAM
    /// circuit-breakers so live sandboxes are never killed due to their own load).
    pub(crate) fn reserve_recovered_sandbox(
        self: &Arc<Self>,
        req: &CreateSandboxRequest,
    ) -> ApiResult<SandboxReservationGuard> {
        if !self.supported_backends.contains(&req.backend) {
            return Err(ApiError::resource_exhausted(format!(
                "backend '{}' is not supported on edge '{}'",
                req.backend, self.edge_id
            ))
            .with_edge_id(&self.edge_id));
        }

        let mut c = self.counters.lock();
        if c.active_sandboxes >= self.max_sandboxes {
            return Err(ApiError::resource_exhausted(format!(
                "edge '{}' active sandboxes ({}/{}) at capacity during recovery",
                self.edge_id, c.active_sandboxes, self.max_sandboxes
            ))
            .with_edge_id(&self.edge_id));
        }

        let next_mem = c.reserved_memory_mb.saturating_add(req.memory_limit_mb);
        if next_mem > self.memory_capacity_mb {
            return Err(ApiError::resource_exhausted(format!(
                "edge '{}' memory capacity exhausted during recovery: requested {} MiB, reserved {}/{} MiB",
                self.edge_id, req.memory_limit_mb, c.reserved_memory_mb, self.memory_capacity_mb
            ))
            .with_edge_id(&self.edge_id));
        }

        let vcpus = req.effective_cpu_cores_ceil();
        c.active_sandboxes += 1;
        c.reserved_memory_mb = next_mem;
        c.reserved_vcpus = c.reserved_vcpus.saturating_add(vcpus);

        Ok(SandboxReservationGuard {
            controller: Arc::clone(self),
            memory_mb: req.memory_limit_mb,
            vcpus,
            committed: false,
        })
    }

    /// Release `(1 slot, memory_mb, vcpus)` previously committed for a live sandbox.
    pub(crate) fn release_sandbox(&self, memory_mb: u64, vcpus: u32) {
        let mut c = self.counters.lock();
        c.active_sandboxes = c.active_sandboxes.saturating_sub(1);
        c.reserved_memory_mb = c.reserved_memory_mb.saturating_sub(memory_mb);
        c.reserved_vcpus = c.reserved_vcpus.saturating_sub(vcpus);
    }

    /// Atomically check `FnCall` capability, GPU tags, host watermarks, and slot headroom for a stateless invoke.
    pub(crate) fn try_admit_fncall(
        self: &Arc<Self>,
        req: &FnCallInvokeRequest,
    ) -> ApiResult<FnCallReservationGuard> {
        if !self.supported_backends.contains(&BackendKind::FnCall) {
            self.rejections
                .unsupported_backend
                .fetch_add(1, Ordering::Relaxed);
            return Err(ApiError::resource_exhausted(format!(
                "backend 'fncall' is not supported on edge '{}'",
                self.edge_id
            ))
            .with_edge_id(&self.edge_id));
        }

        match req.gpu_mode {
            GpuMode::None => {}
            GpuMode::Shared => {
                if !self.hardware_tags.iter().any(|t| t == "gpu") {
                    self.rejections
                        .missing_hardware_tag
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(ApiError::resource_exhausted(format!(
                        "gpu_mode 'shared' requires hardware tag 'gpu' on edge '{}'",
                        self.edge_id
                    ))
                    .with_edge_id(&self.edge_id));
                }
            }
            GpuMode::ExclusiveMig => {
                if !self.hardware_tags.iter().any(|t| t == "mig") {
                    self.rejections
                        .missing_hardware_tag
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(ApiError::resource_exhausted(format!(
                        "gpu_mode 'exclusive_mig' requires hardware tag 'mig' on edge '{}'",
                        self.edge_id
                    ))
                    .with_edge_id(&self.edge_id));
                }
            }
        }

        self.check_host_watermarks()?;

        let mut c = self.counters.lock();
        if c.active_sandboxes >= self.max_sandboxes {
            self.rejections.slot.fetch_add(1, Ordering::Relaxed);
            return Err(ApiError::resource_exhausted(format!(
                "edge '{}' active slots ({}/{}) exhausted for fncall",
                self.edge_id, c.active_sandboxes, self.max_sandboxes
            ))
            .with_edge_id(&self.edge_id));
        }

        let group_key = (
            BackendKind::FnCall,
            req.project_id.clone().unwrap_or_else(|| "root".to_string()),
            req.task_id.clone(),
        );
        c.active_sandboxes += 1;
        c.active_fncalls += 1;
        *c.fncall_groups.entry(group_key.clone()).or_insert(0) += 1;

        Ok(FnCallReservationGuard {
            controller: Arc::clone(self),
            group_key,
        })
    }
}

/// RAII guard for a provisional sandbox admission reservation.
pub(crate) struct SandboxReservationGuard {
    controller: Arc<AdmissionController>,
    memory_mb: u64,
    vcpus: u32,
    committed: bool,
}

impl SandboxReservationGuard {
    /// Transfer this reservation's ownership to `SandboxRecord::admission_released` so `Drop`
    /// will not roll it back independently.
    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for SandboxReservationGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.controller.release_sandbox(self.memory_mb, self.vcpus);
        }
    }
}

/// RAII guard releasing an in-flight `FnCall` slot when the invocation completes or drops.
pub(crate) struct FnCallReservationGuard {
    controller: Arc<AdmissionController>,
    group_key: FnCallGroupKey,
}

impl Drop for FnCallReservationGuard {
    fn drop(&mut self) {
        let mut c = self.controller.counters.lock();
        c.active_sandboxes = c.active_sandboxes.saturating_sub(1);
        c.active_fncalls = c.active_fncalls.saturating_sub(1);
        if let Some(count) = c.fncall_groups.get_mut(&self.group_key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                c.fncall_groups.remove(&self.group_key);
            }
        }
    }
}
