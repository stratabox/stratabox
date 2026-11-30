//! Core sandbox lifecycle enums, creation specs, live status, pause/resume, and firewall DTOs.

use super::default_true;
use super::snapshot::SnapshotRestoreMode;
use crate::constants::{
    DEFAULT_CPU_CORES_LIMIT, DEFAULT_INIT_USER, DEFAULT_MEMORY_LIMIT_MB,
    DEFAULT_TTL_MAX_LIFETIME_SECS, DEFAULT_TTL_RUNNING_STOP_SECS,
};
use crate::id::SandboxId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

fn default_memory_limit_mb() -> u64 {
    DEFAULT_MEMORY_LIMIT_MB
}
fn default_cpu_cores_limit() -> u32 {
    DEFAULT_CPU_CORES_LIMIT
}
fn default_ttl_running_stop() -> u64 {
    DEFAULT_TTL_RUNNING_STOP_SECS
}
fn default_ttl_max_lifetime() -> u64 {
    DEFAULT_TTL_MAX_LIFETIME_SECS
}
fn default_init_user() -> String {
    DEFAULT_INIT_USER.to_string()
}

/// StrataBox sandbox runtime backend.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum BackendKind {
    #[serde(alias = "fn_call", alias = "FnCall", alias = "fn", alias = "FNCALL")]
    FnCall,
    #[default]
    #[serde(alias = "Container", alias = "ctr", alias = "CONTAINER")]
    Container,
    #[serde(
        alias = "micro_vm",
        alias = "MicroVm",
        alias = "uvm",
        alias = "MICROVM"
    )]
    MicroVm,
    #[serde(alias = "full_vm", alias = "FullVm", alias = "vm", alias = "FULLVM")]
    FullVm,
}

impl BackendKind {
    pub const ALL: [Self; 4] = [Self::FnCall, Self::Container, Self::MicroVm, Self::FullVm];

    /// Compact code embedded inside `SandboxId` (`stratabox-<edge_id>-<backend_code>-<uid>`).
    pub const fn short_code(self) -> &'static str {
        match self {
            Self::FnCall => "fn",
            Self::Container => "ctr",
            Self::MicroVm => "uvm",
            Self::FullVm => "vm",
        }
    }

    /// Canonical wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FnCall => "fncall",
            Self::Container => "container",
            Self::MicroVm => "microvm",
            Self::FullVm => "fullvm",
        }
    }

    /// Parse either short code (`fn`, `ctr`, `uvm`, `vm`) or full name (`fncall`, `container`, ...).
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "fn" | "fncall" | "fn_call" => Some(Self::FnCall),
            "ctr" | "container" => Some(Self::Container),
            "uvm" | "microvm" | "micro_vm" => Some(Self::MicroVm),
            "vm" | "fullvm" | "full_vm" => Some(Self::FullVm),
            _ => None,
        }
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CPU Quality-of-Service class:
/// - `LS`: Latency-Sensitive (normal scheduling + `PR_SCHED_CORE` SMT sibling isolation).
/// - `BE`: Best-Effort (`SCHED_IDLE` / `cpu.idle = 1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum QoSClass {
    #[serde(alias = "ls", alias = "Ls")]
    LS,
    #[default]
    #[serde(alias = "be", alias = "Be")]
    BE,
}

/// Stateful sandbox lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SandboxState {
    #[serde(alias = "creating", alias = "Creating")]
    Creating,
    #[serde(alias = "running", alias = "Running")]
    Running,
    #[serde(alias = "paused", alias = "Paused")]
    Paused,
    #[serde(alias = "stopping", alias = "Stopping")]
    Stopping,
    #[serde(alias = "stopped", alias = "Stopped")]
    Stopped,
    #[serde(alias = "failed", alias = "Failed")]
    Failed,
}

impl SandboxState {
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }
}

/// Composable immutable layer classification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerKind {
    #[serde(alias = "BASE", alias = "Base")]
    Base,
    #[default]
    #[serde(alias = "WORKSPACE", alias = "Workspace")]
    Workspace,
    #[serde(alias = "TOOLKIT", alias = "Toolkit")]
    Toolkit,
}

/// GPU execution mode for `FnCall` workers and stateful `Container` sandboxes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuMode {
    #[default]
    #[serde(alias = "NONE", alias = "None")]
    None,
    #[serde(alias = "SHARED", alias = "Shared")]
    Shared,
    #[serde(alias = "EXCLUSIVE_MIG", alias = "ExclusiveMig", alias = "mig")]
    ExclusiveMig,
}

/// Sandbox creation request (`Container`, `MicroVm`, or `FullVm`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSandboxRequest {
    #[serde(default)]
    pub backend: BackendKind,
    #[serde(default, alias = "image", skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_layer: Option<String>,
    #[serde(default)]
    pub workspace_layers: Vec<String>,
    #[serde(default)]
    pub toolkit_layers: Vec<String>,
    #[serde(default = "default_memory_limit_mb")]
    pub memory_limit_mb: u64,
    #[serde(default = "default_cpu_cores_limit")]
    pub cpu_cores_limit: u32,
    #[serde(default)]
    pub qos_class: QoSClass,
    #[serde(default)]
    pub gpu_mode: GpuMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(default = "default_ttl_running_stop")]
    pub ttl_running_stop: u64,
    #[serde(default = "default_ttl_max_lifetime")]
    pub ttl_max_lifetime: u64,
    #[serde(default)]
    pub network_rules: BTreeMap<String, bool>,
    #[serde(default)]
    pub custom_network_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub knowledge_cutoff: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_repos: Vec<String>,
    #[serde(default = "default_init_user")]
    pub init_user: String,
    #[serde(default)]
    pub hardware_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub enable_docker_disk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_auto_pause_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_quota_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millicores: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
    #[serde(default = "default_true")]
    pub apply_oci_config: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_restore_mode: Option<SnapshotRestoreMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub init_dirs: Vec<String>,
}

impl Default for CreateSandboxRequest {
    fn default() -> Self {
        Self {
            backend: BackendKind::Container,
            container_image: None,
            base_layer: None,
            workspace_layers: Vec::new(),
            toolkit_layers: Vec::new(),
            memory_limit_mb: DEFAULT_MEMORY_LIMIT_MB,
            cpu_cores_limit: DEFAULT_CPU_CORES_LIMIT,
            qos_class: QoSClass::BE,
            gpu_mode: GpuMode::None,
            gpu_count: None,
            ttl_running_stop: DEFAULT_TTL_RUNNING_STOP_SECS,
            ttl_max_lifetime: DEFAULT_TTL_MAX_LIFETIME_SECS,
            network_rules: BTreeMap::new(),
            custom_network_allowlist: Vec::new(),
            knowledge_cutoff: None,
            blocked_repos: Vec::new(),
            init_user: DEFAULT_INIT_USER.to_string(),
            hardware_tags: Vec::new(),
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            enable_docker_disk: false,
            create_timeout_ms: None,
            idle_auto_pause_ms: None,
            scratch_quota_mb: None,
            cpu_millicores: None,
            dns_servers: Vec::new(),
            apply_oci_config: true,
            from_snapshot_id: None,
            snapshot_restore_mode: None,
            init_dirs: Vec::new(),
        }
    }
}

impl CreateSandboxRequest {
    /// Effective GPU/MIG slice count requested (`0` when `gpu_mode == GpuMode::None`,
    /// otherwise `gpu_count.unwrap_or(1).max(1)`).
    pub fn effective_gpu_count(&self) -> u32 {
        if self.gpu_mode == GpuMode::None {
            0
        } else {
            self.gpu_count.unwrap_or(1).max(1)
        }
    }

    /// Effective hardware capability tags required by this sandbox request, automatically
    /// including `"gpu"` for `GpuMode::Shared` and `"mig"` for `GpuMode::ExclusiveMig`.
    pub fn effective_hardware_tags(&self) -> Vec<String> {
        let mut tags = self.hardware_tags.clone();
        match self.gpu_mode {
            GpuMode::None => {}
            GpuMode::Shared => {
                if !tags.iter().any(|t| t == "gpu") {
                    tags.push("gpu".to_string());
                }
            }
            GpuMode::ExclusiveMig => {
                if !tags.iter().any(|t| t == "mig") {
                    tags.push("mig".to_string());
                }
            }
        }
        tags
    }

    /// Returns `base_layer` if explicitly set, otherwise `container_image`.
    pub fn effective_base_layer(&self) -> Option<&str> {
        self.base_layer
            .as_deref()
            .or(self.container_image.as_deref())
    }

    /// All immutable layers requested by this sandbox (base + workspaces + toolkits).
    pub fn all_requested_layers(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(base) = self.effective_base_layer() {
            out.push(base.to_string());
        }
        out.extend(self.workspace_layers.iter().cloned());
        out.extend(self.toolkit_layers.iter().cloned());
        out
    }

    /// Effective CPU limit in millicores (`1000 == 1 vCPU`).
    pub fn effective_cpu_millicores(&self) -> u32 {
        self.cpu_millicores
            .filter(|&m| m > 0)
            .unwrap_or_else(|| self.cpu_cores_limit.max(1).saturating_mul(1000))
    }

    /// Effective integer vCPU count (rounded up from `effective_cpu_millicores`, min 1).
    pub fn effective_cpu_cores_ceil(&self) -> u32 {
        self.effective_cpu_millicores().div_ceil(1000).max(1)
    }
}

/// Canonical metadata & live status representation of a StrataBox sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub sandbox_id: SandboxId,
    pub edge_id: String,
    pub backend: BackendKind,
    pub state: SandboxState,
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub qos_class: QoSClass,
    #[serde(default)]
    pub gpu_mode: GpuMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allocated_gpus: Vec<String>,
    pub memory_limit_mb: u64,
    pub cpu_cores_limit: u32,
    pub ttl_running_stop: u64,
    pub ttl_max_lifetime: u64,
    pub init_user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_layer: Option<String>,
    #[serde(default)]
    pub workspace_layers: Vec<String>,
    #[serde(default)]
    pub toolkit_layers: Vec<String>,
    #[serde(default)]
    pub network_rules: BTreeMap<String, bool>,
    #[serde(default)]
    pub custom_network_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub knowledge_cutoff: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_repos: Vec<String>,
    pub created_at_ms: u64,
    pub last_active_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_auto_pause_ms: Option<u64>,
    #[serde(default)]
    pub pause_count: u64,
    #[serde(default)]
    pub auto_pause_count: u64,
    #[serde(default)]
    pub resume_count: u64,
    #[serde(default)]
    pub auto_resume_count: u64,
    #[serde(default)]
    pub reclaimed_bytes: u64,
    #[serde(default)]
    pub total_paused_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_mode: Option<String>,
}

pub type CreateSandboxResponse = SandboxInfo;
pub type GetSandboxResponse = SandboxInfo;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListSandboxesQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<SandboxState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default)]
    pub include_stopped: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListSandboxesResponse {
    pub sandboxes: Vec<SandboxInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchStopSandboxesResponse {
    pub stopped_ids: Vec<String>,
    #[serde(default)]
    pub failed: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PauseResponse {
    pub sandbox_id: SandboxId,
    pub state: SandboxState,
    pub reclaimed_bytes: u64,
    #[serde(default)]
    pub cgroup_reclaimed_bytes: u64,
    #[serde(default)]
    pub advised_vma_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeResponse {
    pub sandbox_id: SandboxId,
    pub state: SandboxState,
    #[serde(default)]
    pub auto_resumed: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopSandboxResponse {
    pub sandbox_id: SandboxId,
    pub state: SandboxState,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateNetworkRulesRequest {
    #[serde(default)]
    pub network_rules: BTreeMap<String, bool>,
    #[serde(default)]
    pub custom_network_allowlist: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateNetworkRulesResponse {
    pub sandbox_id: SandboxId,
    pub network_rules: BTreeMap<String, bool>,
    pub custom_network_allowlist: Vec<String>,
}

pub const MAX_FORK_COUNT: usize = 128;

fn default_fork_count() -> usize {
    1
}

/// Request body for `POST /v1/sandboxes/{id}/fork` (`POST /v1/edge/sandboxes/{id}/fork`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkSandboxRequest {
    #[serde(default = "default_fork_count")]
    pub count: usize,
    #[serde(default)]
    pub restore_mode: SnapshotRestoreMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_pause_idle_secs: Option<u64>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl Default for ForkSandboxRequest {
    fn default() -> Self {
        Self {
            count: 1,
            restore_mode: SnapshotRestoreMode::Auto,
            ttl_secs: None,
            auto_pause_idle_secs: None,
            labels: BTreeMap::new(),
        }
    }
}

/// Response body for `POST /v1/sandboxes/{id}/fork` (`POST /v1/edge/sandboxes/{id}/fork`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkSandboxResponse {
    pub parent_id: String,
    pub snapshot_id: String,
    pub sandboxes: Vec<SandboxInfo>,
    pub duration_ms: u64,
}

#[cfg(test)]
mod l7_serde_tests {
    use super::*;

    #[test]
    fn knowledge_cutoff_and_blocked_repos_serde_wire_contract() {
        let default_req = CreateSandboxRequest::default();
        assert!(default_req.knowledge_cutoff.is_none());
        assert!(default_req.blocked_repos.is_empty());

        let default_val = serde_json::to_value(&default_req).unwrap();
        assert!(default_val.get("knowledge_cutoff").is_none());
        assert!(default_val.get("blocked_repos").is_none());

        let parsed: CreateSandboxRequest = serde_json::from_str(
            r#"{
                "knowledge_cutoff": "2025-03-01",
                "blocked_repos": ["django/django", "https://github.com/pallets/flask.git"]
            }"#,
        )
        .unwrap();
        assert_eq!(parsed.knowledge_cutoff.as_deref(), Some("2025-03-01"));
        assert_eq!(
            parsed.blocked_repos,
            vec!["django/django", "https://github.com/pallets/flask.git"]
        );

        let roundtrip: CreateSandboxRequest =
            serde_json::from_str(&serde_json::to_string(&parsed).unwrap()).unwrap();
        assert_eq!(roundtrip.knowledge_cutoff, parsed.knowledge_cutoff);
        assert_eq!(roundtrip.blocked_repos, parsed.blocked_repos);
    }
}
