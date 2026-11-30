//! Stateless `FnCall` fast-path invocation DTOs.

use super::exec_fs::{default_exec_timeout_ms, default_max_stdout_bytes};
use super::sandbox::GpuMode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FnCallInvokeRequest {
    pub language: String,
    pub code: String,
    /// Auxiliary workspace files mapped from relative path -> UTF-8 content.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// Optional binary files mapped from relative path -> base64 content.
    #[serde(default)]
    pub files_b64: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
    #[serde(default)]
    pub use_warm_python: bool,
    #[serde(default)]
    pub gpu_mode: GpuMode,
    #[serde(default = "default_exec_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_stdout_bytes")]
    pub max_output_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub return_workspace_files: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FnCallInvokeResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub compile_duration_ms: u64,
    pub run_duration_ms: u64,
    pub warm_hit: bool,
    pub edge_id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub output_files_b64: BTreeMap<String, String>,
}
