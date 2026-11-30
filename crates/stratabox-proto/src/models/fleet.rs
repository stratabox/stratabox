//! Watcher fleet heartbeat, host telemetry, and Power-of-k placement engine DTOs.

use super::sandbox::{BackendKind, GpuMode};
use crate::constants::DEFAULT_CPU_CORES_LIMIT;
use serde::{Deserialize, Serialize};

fn default_cpu_cores_limit() -> u32 {
    DEFAULT_CPU_CORES_LIMIT
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxGroupCount {
    pub backend: BackendKind,
    pub edge_id: String,
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub count: u32,
}

/// Host-level resource telemetry sampled from `/proc/stat`, `/proc/meminfo`, and `statvfs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HostResourceMetrics {
    pub host_cpu_utilization: f64,
    pub mem_available_mb: u64,
    pub mem_total_mb: u64,
    pub swap_free_mb: u64,
    pub swap_total_mb: u64,
    pub disk_available_mb: u64,
    pub disk_total_mb: u64,
    pub inode_free_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeHeartbeatSnapshot {
    pub edge_id: String,
    pub healthy: bool,
    pub endpoint: String,
    pub is_cloud: bool,
    pub supported_backends: Vec<BackendKind>,
    #[serde(default)]
    pub hardware_tags: Vec<String>,
    #[serde(default)]
    pub cached_layers: Vec<String>,
    #[serde(default)]
    pub cached_snapshots: Vec<String>,
    pub cpu_utilization: f64,
    #[serde(default = "default_cpu_cores_limit")]
    pub cpu_cores_total: u32,
    pub memory_used_mb: u64,
    pub memory_total_mb: u64,
    #[serde(default)]
    pub active_sandboxes: u32,
    pub max_sandboxes: u32,
    #[serde(default)]
    pub counts_by_group: Vec<SandboxGroupCount>,
    #[serde(default)]
    pub timestamp_ms: u64,
    #[serde(default)]
    pub paused_sandboxes: u32,
    #[serde(default)]
    pub auto_pause_count: u64,
    #[serde(default)]
    pub auto_resume_count: u64,
    #[serde(default)]
    pub reclaimed_bytes_total: u64,
    #[serde(default)]
    pub paused_gib_hours_saved: f64,
    #[serde(default)]
    pub fncall_warm_pool: u64,
    #[serde(default)]
    pub fncall_warm_hits: u64,
    #[serde(default)]
    pub fncall_invocations: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_resources: Option<HostResourceMetrics>,
}

impl EdgeHeartbeatSnapshot {
    /// Normalized slot/resource load ratio in `0.0..=1.0+` used as `WatcherSnapshotLoad(n)`.
    pub fn load_ratio(&self) -> f64 {
        let slot_ratio = if self.max_sandboxes > 0 {
            self.active_sandboxes as f64 / self.max_sandboxes as f64
        } else {
            1.0
        };
        let mem_ratio = if self.memory_total_mb > 0 {
            self.memory_used_mb as f64 / self.memory_total_mb as f64
        } else {
            0.0
        };
        slot_ratio
            .max(mem_ratio * 0.5)
            .max(self.cpu_utilization * 0.5)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FleetSnapshot {
    pub version: u64,
    pub timestamp_ms: u64,
    pub edges: Vec<EdgeHeartbeatSnapshot>,
    pub on_prem_utilization: f64,
    #[serde(default)]
    pub total_paused_sandboxes: u32,
    #[serde(default)]
    pub total_auto_pause_count: u64,
    #[serde(default)]
    pub total_auto_resume_count: u64,
    #[serde(default)]
    pub total_reclaimed_bytes: u64,
    #[serde(default)]
    pub total_paused_gib_hours_saved: f64,
    #[serde(default)]
    pub total_fncall_warm_hits: u64,
    #[serde(default)]
    pub total_fncall_invocations: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterEdgeRequest {
    pub edge_id: String,
    pub endpoint: String,
    #[serde(default)]
    pub is_cloud: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterEdgeResponse {
    pub registered: bool,
    pub fleet_size: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlacementSelectRequest {
    pub backend: BackendKind,
    #[serde(default)]
    pub gpu_mode: GpuMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(default)]
    pub hardware_tags: Vec<String>,
    #[serde(default)]
    pub required_layers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_snapshot_id: Option<String>,
    #[serde(default)]
    pub memory_limit_mb: u64,
    #[serde(default)]
    pub cpu_cores_limit: u32,
    #[serde(default)]
    pub exclude_edges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlacementSelectResponse {
    pub edge_id: String,
    pub endpoint: String,
    pub is_cloud: bool,
    pub effective_load: f64,
}
