//! Per-node NVIDIA GPU & MIG RAII UUID lease allocator shared across `FnCallPool` and stateful `Container` sandboxes.

mod probe;
#[cfg(test)]
mod tests;

pub use self::probe::{
    discover_nvidia_driver_files_in_dirs, parse_nvidia_smi_list_output, probe_nvidia_driver_files,
    probe_nvidia_gpu_inventory, DiscoveredMigSlice, DiscoveredNvidiaDriverFiles,
    DiscoveredNvidiaGpu, GpuHardwareInventory,
};

use self::probe::probe_proc_mig_cap_minors;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::GpuMode;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Per-node GPU and MIG allocator enforcing exclusive UUID checkout concurrency across
/// stateless `FnCallPool` invocations and stateful `Container` sandboxes.
pub struct GpuDeviceAllocator {
    inventory: GpuHardwareInventory,
    driver_files: DiscoveredNvidiaDriverFiles,
    mig_cap_overrides: BTreeMap<String, Vec<PathBuf>>,
    shared_rr: AtomicUsize,
    exclusive_total: usize,
    exclusive_ids: Arc<Mutex<Vec<String>>>,
    exclusive_sem: Arc<Semaphore>,
    exclusive_mode_label: &'static str,
}

/// RAII lease returned by [`GpuDeviceAllocator::acquire`] or
/// [`GpuDeviceAllocator::try_acquire_for_sandbox`], automatically returning exclusive
/// MIG/GPU UUIDs back to the idle pool on `Drop`.
pub struct GpuAllocationLease {
    pub cuda_visible_devices: String,
    pub allocated_gpus: Vec<String>,
    pub hardware_detected: bool,
    pub allocation_mode: &'static str,
    /// Isolated `/dev/<rel>` -> `host_path` character/device node binds for this lease.
    pub dev_binds: Vec<(String, PathBuf)>,
    /// Read-only `(soname, host_path)` NVIDIA/CUDA driver shared libraries for this lease.
    pub driver_lib_binds: Vec<(String, PathBuf)>,
    /// Optional host `nvidia-smi` binary to bind-mount read-only into the container.
    pub nvidia_smi_path: Option<PathBuf>,
    returned_ids: Vec<String>,
    pool_ref: Option<Arc<Mutex<Vec<String>>>>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl GpuAllocationLease {
    fn empty(
        hardware_detected: bool,
        allocation_mode: &'static str,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            cuda_visible_devices: String::new(),
            allocated_gpus: Vec::new(),
            hardware_detected,
            allocation_mode,
            dev_binds: Vec::new(),
            driver_lib_binds: Vec::new(),
            nvidia_smi_path: None,
            returned_ids: Vec::new(),
            pool_ref: None,
            _permit: permit,
        }
    }
}

impl Drop for GpuAllocationLease {
    fn drop(&mut self) {
        if let Some(pool) = self.pool_ref.take() {
            if !self.returned_ids.is_empty() {
                let mut guard = pool.lock();
                for id in self.returned_ids.drain(..) {
                    guard.push(id);
                }
            }
        }
    }
}

impl GpuDeviceAllocator {
    pub fn from_inventory(inventory: GpuHardwareInventory) -> Self {
        let drivers = if inventory.hardware_present {
            probe_nvidia_driver_files()
        } else {
            DiscoveredNvidiaDriverFiles::default()
        };
        Self::from_inventory_and_drivers(inventory, drivers)
    }

    pub fn from_inventory_and_drivers(
        inventory: GpuHardwareInventory,
        driver_files: DiscoveredNvidiaDriverFiles,
    ) -> Self {
        let (exclusive_list, mode_label) = if !inventory.mig_instances.is_empty() {
            (
                inventory
                    .mig_instances
                    .iter()
                    .rev()
                    .map(|m| m.uuid.clone())
                    .collect::<Vec<_>>(),
                "exclusive-mig",
            )
        } else if !inventory.gpus.is_empty() {
            (
                inventory
                    .gpus
                    .iter()
                    .rev()
                    .map(|g| g.uuid.clone())
                    .collect::<Vec<_>>(),
                "exclusive-gpu",
            )
        } else {
            (Vec::new(), "fallback-no-hardware")
        };

        let exclusive_total = exclusive_list.len();
        let permits = exclusive_total.max(1);

        Self {
            inventory,
            driver_files,
            mig_cap_overrides: BTreeMap::new(),
            shared_rr: AtomicUsize::new(0),
            exclusive_total,
            exclusive_ids: Arc::new(Mutex::new(exclusive_list)),
            exclusive_sem: Arc::new(Semaphore::new(permits)),
            exclusive_mode_label: mode_label,
        }
    }

    /// Attach explicit per-MIG-UUID `/dev/nvidia-caps/nvidia-cap*` device node mappings.
    pub fn with_mig_cap_nodes(
        mut self,
        mig_uuid: impl Into<String>,
        cap_nodes: Vec<PathBuf>,
    ) -> Self {
        self.mig_cap_overrides.insert(mig_uuid.into(), cap_nodes);
        self
    }

    pub fn inventory(&self) -> &GpuHardwareInventory {
        &self.inventory
    }

    pub fn driver_files(&self) -> &DiscoveredNvidiaDriverFiles {
        &self.driver_files
    }

    pub fn available_exclusive_slices(&self) -> usize {
        if self.exclusive_total == 0 {
            0
        } else {
            self.exclusive_sem.available_permits()
        }
    }

    pub fn total_exclusive_slices(&self) -> usize {
        self.exclusive_total
    }

    /// Re-reserve exclusive MIG/GPU UUIDs for a hot-reattached sandbox so concurrent spawns
    /// never double-assign an active slice, returning an RAII lease that releases on `Drop`.
    pub fn reserve_recovered_gpus(
        &self,
        mode: GpuMode,
        allocated_gpus: &[String],
    ) -> Option<GpuAllocationLease> {
        if allocated_gpus.is_empty() {
            return None;
        }
        if mode == GpuMode::ExclusiveMig && self.exclusive_total > 0 {
            let mut claimed = Vec::new();
            {
                let mut pool = self.exclusive_ids.lock();
                for id in allocated_gpus {
                    if let Some(pos) = pool.iter().position(|x| x == id) {
                        pool.remove(pos);
                        claimed.push(id.clone());
                    }
                }
            }
            let permit = if !claimed.is_empty() {
                Arc::clone(&self.exclusive_sem)
                    .try_acquire_many_owned(claimed.len() as u32)
                    .ok()
            } else {
                None
            };
            let pool_ref = (!claimed.is_empty()).then(|| Arc::clone(&self.exclusive_ids));
            return Some(GpuAllocationLease {
                cuda_visible_devices: allocated_gpus.join(","),
                allocated_gpus: allocated_gpus.to_vec(),
                hardware_detected: self.inventory.hardware_present,
                allocation_mode: self.exclusive_mode_label,
                dev_binds: Vec::new(),
                driver_lib_binds: Vec::new(),
                nvidia_smi_path: None,
                returned_ids: claimed,
                pool_ref,
                _permit: permit,
            });
        }
        Some(self.build_active_lease(allocated_gpus.to_vec(), "recovered-shared", None))
    }

    fn resolve_shared_control_nodes(&self) -> Vec<(String, PathBuf)> {
        let mut by_name: BTreeMap<String, PathBuf> = BTreeMap::new();
        const CTRL_NAMES: &[&str] = &["nvidiactl", "nvidia-uvm", "nvidia-uvm-tools"];

        for node in &self.inventory.device_nodes {
            let Some(fname) = node.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if CTRL_NAMES.contains(&fname) && node.exists() {
                by_name.insert(fname.to_string(), node.clone());
            }
        }
        for &ctrl in CTRL_NAMES {
            if !by_name.contains_key(ctrl) {
                let host_p = PathBuf::from(format!("/dev/{ctrl}"));
                if host_p.exists() {
                    by_name.insert(ctrl.to_string(), host_p);
                }
            }
        }
        by_name.into_iter().collect()
    }

    fn resolve_mig_cap_nodes_for_slice(&self, mig: &DiscoveredMigSlice) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        if let Some(explicit) = self.mig_cap_overrides.get(&mig.uuid) {
            for p in explicit {
                if p.exists() {
                    if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                        out.push((format!("nvidia-caps/{fname}"), p.clone()));
                    }
                }
            }
            return out;
        }

        let mut inv_caps: Vec<&PathBuf> = self
            .inventory
            .device_nodes
            .iter()
            .filter(|p| {
                p.exists()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|s| s.starts_with("nvidia-cap"))
            })
            .collect();
        inv_caps.sort();

        if !inv_caps.is_empty() {
            let pos = self
                .inventory
                .mig_instances
                .iter()
                .position(|m| m.uuid == mig.uuid)
                .unwrap_or(mig.device_index as usize);
            if inv_caps.len() >= self.inventory.mig_instances.len()
                && !self.inventory.mig_instances.is_empty()
            {
                let per_slice = inv_caps.len() / self.inventory.mig_instances.len();
                let start = pos * per_slice;
                let end = if pos + 1 == self.inventory.mig_instances.len() {
                    inv_caps.len()
                } else {
                    start + per_slice
                };
                for p in &inv_caps[start..end] {
                    if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                        out.push((format!("nvidia-caps/{fname}"), (*p).clone()));
                    }
                }
                return out;
            }
            for p in inv_caps {
                if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                    out.push((format!("nvidia-caps/{fname}"), p.clone()));
                }
            }
            return out;
        }

        for p in probe_proc_mig_cap_minors(mig.parent_gpu_index) {
            if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                out.push((format!("nvidia-caps/{fname}"), p));
            }
        }
        out
    }

    fn build_dev_binds_for_uuids(&self, uuids: &[String]) -> Vec<(String, PathBuf)> {
        if uuids.is_empty() {
            return Vec::new();
        }
        let mut binds: BTreeMap<String, PathBuf> = BTreeMap::new();

        for (rel, path) in self.resolve_shared_control_nodes() {
            binds.insert(rel, path);
        }

        for uuid in uuids {
            if let Some(gpu) = self.inventory.gpus.iter().find(|g| &g.uuid == uuid) {
                if gpu.device_node.exists() {
                    binds.insert(format!("nvidia{}", gpu.index), gpu.device_node.clone());
                }
            } else if let Some(mig) = self
                .inventory
                .mig_instances
                .iter()
                .find(|m| &m.uuid == uuid)
            {
                if let Some(parent_gpu) = self
                    .inventory
                    .gpus
                    .iter()
                    .find(|g| g.index == mig.parent_gpu_index)
                {
                    if parent_gpu.device_node.exists() {
                        binds.insert(
                            format!("nvidia{}", parent_gpu.index),
                            parent_gpu.device_node.clone(),
                        );
                    }
                } else {
                    let fallback_parent =
                        PathBuf::from(format!("/dev/nvidia{}", mig.parent_gpu_index));
                    if fallback_parent.exists() {
                        binds.insert(format!("nvidia{}", mig.parent_gpu_index), fallback_parent);
                    }
                }

                for (cap_rel, cap_path) in self.resolve_mig_cap_nodes_for_slice(mig) {
                    binds.insert(cap_rel, cap_path);
                }
            }
        }

        binds.into_iter().collect()
    }

    fn build_active_lease(
        &self,
        uuids: Vec<String>,
        allocation_mode: &'static str,
        exclusive_permit: Option<OwnedSemaphorePermit>,
    ) -> GpuAllocationLease {
        let cuda_visible_devices = uuids.join(",");
        let dev_binds = self.build_dev_binds_for_uuids(&uuids);
        let (returned_ids, pool_ref) = if exclusive_permit.is_some() {
            (uuids.clone(), Some(Arc::clone(&self.exclusive_ids)))
        } else {
            (Vec::new(), None)
        };
        GpuAllocationLease {
            cuda_visible_devices,
            allocated_gpus: uuids,
            hardware_detected: true,
            allocation_mode,
            dev_binds,
            driver_lib_binds: self.driver_files.driver_libs.clone(),
            nvidia_smi_path: self.driver_files.nvidia_smi.clone(),
            returned_ids,
            pool_ref,
            _permit: exclusive_permit,
        }
    }

    /// Acquire a single-invocation GPU/MIG lease for `FnCallPool`.
    pub async fn acquire(&self, mode: GpuMode) -> ApiResult<GpuAllocationLease> {
        match mode {
            GpuMode::None => Ok(GpuAllocationLease::empty(
                self.inventory.hardware_present,
                "none",
                None,
            )),
            GpuMode::Shared => {
                if !self.inventory.gpus.is_empty() {
                    let idx =
                        self.shared_rr.fetch_add(1, Ordering::Relaxed) % self.inventory.gpus.len();
                    let uuid = self.inventory.gpus[idx].uuid.clone();
                    Ok(self.build_active_lease(vec![uuid], "shared-gpu", None))
                } else if !self.inventory.mig_instances.is_empty() {
                    let idx = self.shared_rr.fetch_add(1, Ordering::Relaxed)
                        % self.inventory.mig_instances.len();
                    let uuid = self.inventory.mig_instances[idx].uuid.clone();
                    Ok(self.build_active_lease(vec![uuid], "shared-mig", None))
                } else {
                    Ok(GpuAllocationLease::empty(
                        false,
                        "fallback-no-hardware",
                        None,
                    ))
                }
            }
            GpuMode::ExclusiveMig => {
                let permit = Arc::clone(&self.exclusive_sem)
                    .acquire_owned()
                    .await
                    .map_err(|_| ApiError::internal("GPU/MIG allocator semaphore closed"))?;
                if let Some(uuid) = self.exclusive_ids.lock().pop() {
                    Ok(self.build_active_lease(
                        vec![uuid],
                        self.exclusive_mode_label,
                        Some(permit),
                    ))
                } else {
                    Ok(GpuAllocationLease::empty(
                        false,
                        "fallback-no-hardware",
                        Some(permit),
                    ))
                }
            }
        }
    }

    /// Non-blocking GPU/MIG slice checkout for stateful `Container` sandboxes supporting `gpu_count >= 1`.
    pub fn try_acquire_for_sandbox(
        &self,
        mode: GpuMode,
        requested_count: u32,
    ) -> ApiResult<GpuAllocationLease> {
        if mode == GpuMode::None {
            return Ok(GpuAllocationLease::empty(
                self.inventory.hardware_present,
                "none",
                None,
            ));
        }

        let count = requested_count.max(1) as usize;

        match mode {
            GpuMode::None => unreachable!(),
            GpuMode::Shared => {
                if !self.inventory.gpus.is_empty() {
                    let total = self.inventory.gpus.len();
                    if count > total {
                        return Err(ApiError::resource_exhausted(format!(
                            "requested gpu_count={count} exceeds available node GPUs ({total})"
                        )));
                    }
                    let start = self.shared_rr.fetch_add(count, Ordering::Relaxed) % total;
                    let uuids: Vec<String> = (0..count)
                        .map(|off| self.inventory.gpus[(start + off) % total].uuid.clone())
                        .collect();
                    Ok(self.build_active_lease(uuids, "shared-gpu", None))
                } else if !self.inventory.mig_instances.is_empty() {
                    let total = self.inventory.mig_instances.len();
                    if count > total {
                        return Err(ApiError::resource_exhausted(format!(
                            "requested gpu_count={count} exceeds available node MIG slices ({total})"
                        )));
                    }
                    let start = self.shared_rr.fetch_add(count, Ordering::Relaxed) % total;
                    let uuids: Vec<String> = (0..count)
                        .map(|off| {
                            self.inventory.mig_instances[(start + off) % total]
                                .uuid
                                .clone()
                        })
                        .collect();
                    Ok(self.build_active_lease(uuids, "shared-mig", None))
                } else {
                    Err(ApiError::resource_exhausted(
                        "no NVIDIA GPU hardware available on this edge node for gpu_mode=shared",
                    ))
                }
            }
            GpuMode::ExclusiveMig => {
                if self.exclusive_total == 0 {
                    return Err(ApiError::resource_exhausted(
                        "no NVIDIA MIG slices or exclusive GPUs available on this edge node",
                    ));
                }
                if count > self.exclusive_total {
                    return Err(ApiError::resource_exhausted(format!(
                        "requested gpu_count={count} exceeds total node exclusive GPU/MIG slices ({})",
                        self.exclusive_total
                    )));
                }

                let permit = Arc::clone(&self.exclusive_sem)
                    .try_acquire_many_owned(count as u32)
                    .map_err(|_| {
                        ApiError::resource_exhausted(format!(
                            "all NVIDIA GPU/MIG slices busy (requested={count}, available={}/{})",
                            self.available_exclusive_slices(),
                            self.exclusive_total
                        ))
                    })?;

                let uuids = {
                    let mut guard = self.exclusive_ids.lock();
                    if guard.len() < count {
                        return Err(ApiError::resource_exhausted(format!(
                            "insufficient idle GPU/MIG slices in pool (requested={count}, idle={})",
                            guard.len()
                        )));
                    }
                    let mut out = Vec::with_capacity(count);
                    for _ in 0..count {
                        if let Some(u) = guard.pop() {
                            out.push(u);
                        }
                    }
                    out
                };

                Ok(self.build_active_lease(uuids, self.exclusive_mode_label, Some(permit)))
            }
        }
    }
}
