//! Clap argument definitions and request builders for `stratabox create` and `stratabox run`.

use super::super::args::{FirecrackerCliArgs, DEFAULT_CLI_ENDPOINT};
use anyhow::{bail, Context, Result};
use clap::{Args, ValueEnum};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use stratabox_control::DEFAULT_ROOT_TOKEN;
use stratabox_proto::constants::{
    DEFAULT_CPU_CORES_LIMIT, DEFAULT_INIT_USER, DEFAULT_MEMORY_LIMIT_MB, DEFAULT_SESSION_ID,
    DEFAULT_TTL_MAX_LIFETIME_SECS, DEFAULT_TTL_RUNNING_STOP_SECS,
};
use stratabox_proto::models::{
    BackendKind, CloneSnapshotRequest, CreateSandboxRequest, GpuMode, QoSClass, SnapshotRestoreMode,
};

/// Execution backend selector for `stratabox create` and `stratabox run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum BackendArg {
    /// Linux namespaces + EROFS/OverlayFS + cgroup v2/eBPF container sandbox (default)
    #[default]
    #[value(name = "container", alias = "ctr")]
    Container,
    /// Firecracker KVM microVM with virtio-pmem DAX and fast snapshot restore
    #[value(name = "microvm", alias = "uvm", alias = "micro_vm")]
    MicroVm,
    /// QEMU/KVM full hardware virtual machine with AF_VSOCK and DRM support
    #[value(name = "fullvm", alias = "vm", alias = "full_vm")]
    FullVm,
    /// Stateless pre-warmed containerized function worker pool (< 5 ms warm hit)
    #[value(name = "fncall", alias = "fn", alias = "fn_call")]
    FnCall,
}

impl From<BackendArg> for BackendKind {
    fn from(v: BackendArg) -> Self {
        match v {
            BackendArg::Container => Self::Container,
            BackendArg::MicroVm => Self::MicroVm,
            BackendArg::FullVm => Self::FullVm,
            BackendArg::FnCall => Self::FnCall,
        }
    }
}

impl fmt::Display for BackendArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(BackendKind::from(*self).as_str())
    }
}

/// CPU Quality-of-Service scheduling class (`be` or `ls`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum QosArg {
    /// Best-Effort scheduling (`SCHED_IDLE` / `cpu.idle = 1`)
    #[default]
    #[value(name = "be", alias = "BE")]
    Be,
    /// Latency-Sensitive scheduling (`PR_SCHED_CORE` SMT sibling isolation)
    #[value(name = "ls", alias = "LS")]
    Ls,
}

impl From<QosArg> for QoSClass {
    fn from(v: QosArg) -> Self {
        match v {
            QosArg::Be => Self::BE,
            QosArg::Ls => Self::LS,
        }
    }
}

impl fmt::Display for QosArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Be => f.write_str("be"),
            Self::Ls => f.write_str("ls"),
        }
    }
}

/// Snapshot memory restoration mode for `--from-snapshot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RestoreModeArg {
    /// Lazy demand-paged UFFD memory restore
    #[value(name = "uffd")]
    Uffd,
    /// Eager file-backed memory restore
    #[value(name = "eager", alias = "file")]
    Eager,
    /// Automatic restore backend selection
    #[value(name = "auto", hide = true)]
    Auto,
}

impl From<RestoreModeArg> for SnapshotRestoreMode {
    fn from(v: RestoreModeArg) -> Self {
        match v {
            RestoreModeArg::Uffd => Self::Uffd,
            RestoreModeArg::Eager => Self::File,
            RestoreModeArg::Auto => Self::Auto,
        }
    }
}

impl fmt::Display for RestoreModeArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uffd => f.write_str("uffd"),
            Self::Eager => f.write_str("eager"),
            Self::Auto => f.write_str("auto"),
        }
    }
}

/// Shared sandbox creation options used by both `stratabox create` and `stratabox run`.
#[derive(Debug, Clone, Args)]
pub struct SandboxCreateArgs {
    /// Execution backend (`container`/`ctr`, `microvm`/`uvm`, `fullvm`/`vm`, `fncall`/`fn`).
    #[arg(
        short = 'b',
        long = "backend",
        value_enum,
        default_value_t = BackendArg::Container
    )]
    pub backend: BackendArg,

    /// Base container/VM image or layer identifier (alias for `--base-layer` fallback).
    #[arg(long = "image")]
    pub image: Option<String>,

    /// Immutable EROFS base layer identifier (e.g. `base:default`).
    #[arg(long = "base-layer")]
    pub base_layer: Option<String>,

    /// Composable read-only workspace EROFS layer (`-w ws/repo:v1`, repeatable).
    #[arg(short = 'w', long = "workspace-layer")]
    pub workspace_layers: Vec<String>,

    /// Composable read-only toolkit EROFS layer (`--toolkit-layer tk/harness:v1`, repeatable).
    #[arg(long = "toolkit-layer")]
    pub toolkit_layers: Vec<String>,

    /// Memory limit in MiB (default `4096`).
    #[arg(
        short = 'm',
        long = "memory-mb",
        default_value_t = DEFAULT_MEMORY_LIMIT_MB
    )]
    pub memory_mb: u64,

    /// CPU cores limit (default `4`).
    #[arg(
        short = 'c',
        long = "cpus",
        default_value_t = DEFAULT_CPU_CORES_LIMIT
    )]
    pub cpus: u32,

    /// Fine-grained fractional CPU quota in millicores (`1000` = 1 core).
    #[arg(long = "cpu-millicores")]
    pub cpu_millicores: Option<u32>,

    /// CPU QoS scheduling class (`be` or `ls`, default `be`).
    #[arg(long = "qos", value_enum, default_value_t = QosArg::Be)]
    pub qos: QosArg,

    /// Idle running TTL in seconds before automatic sandbox stop (default `300`).
    #[arg(long = "ttl")]
    pub ttl: Option<u64>,

    /// Hard maximum sandbox lifetime in seconds (default `14400`).
    #[arg(long = "max-lifetime")]
    pub max_lifetime: Option<u64>,

    /// Automatic idle memory freeze threshold in milliseconds (`idle_auto_pause_ms`).
    #[arg(long = "idle-auto-pause-ms")]
    pub idle_auto_pause_ms: Option<u64>,

    /// Writable scratch upperdir quota in MiB.
    #[arg(long = "scratch-quota-mb")]
    pub scratch_quota_mb: Option<u64>,

    /// Initial execution user inside the sandbox (default `root`).
    #[arg(short = 'u', long = "user", default_value = DEFAULT_INIT_USER)]
    pub user: String,

    /// Environment variable (`-e KEY=VAL`, repeatable).
    #[arg(short = 'e', long = "env")]
    pub env_vars: Vec<String>,

    /// Pre-created writable directory inside the sandbox (`--init-dir /logs`, repeatable).
    #[arg(long = "init-dir")]
    pub init_dirs: Vec<String>,

    /// Attach a dedicated writable Docker-in-VM backing disk.
    #[arg(long = "enable-docker-disk", default_value_t = false)]
    pub enable_docker_disk: bool,

    /// Custom outbound network allowlist host or CIDR (`--allow-net 1.1.1.1/32:443`, repeatable).
    #[arg(long = "allow-net")]
    pub allow_net: Vec<String>,

    /// Named service egress policy toggle (`--net-rule pypi=true`, repeatable).
    #[arg(long = "net-rule")]
    pub net_rules: Vec<String>,

    /// Custom upstream DNS server IP (`--dns 1.1.1.1`, repeatable).
    #[arg(long = "dns")]
    pub dns_servers: Vec<String>,

    /// Required node hardware capability tag (`--hardware-tag kvm`, repeatable).
    #[arg(long = "hardware-tag")]
    pub hardware_tags: Vec<String>,

    /// Target IAM project identifier.
    #[arg(long = "project-id")]
    pub project_id: Option<String>,

    /// Optional logical rollout or evaluation task identifier.
    #[arg(long = "task-id")]
    pub task_id: Option<String>,

    /// Clone sandbox from a stored VM snapshot template (`SNAPSHOT_ID`).
    #[arg(long = "from-snapshot")]
    pub from_snapshot: Option<String>,

    /// Snapshot memory restoration mode (`uffd` or `eager`).
    #[arg(long = "restore-mode", value_enum)]
    pub restore_mode: Option<RestoreModeArg>,

    /// Control-plane or standalone Edge HTTP endpoint URL.
    #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
    pub endpoint: String,

    /// IAM bearer token.
    #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
    pub token: String,

    /// Emit structured JSON output instead of plain text.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

impl SandboxCreateArgs {
    /// Validate common creation options before issuing network calls or booting local runtimes.
    pub fn validate(&self) -> Result<()> {
        if self.memory_mb == 0 {
            bail!("--memory-mb must be greater than 0");
        }
        if self.cpus == 0 {
            bail!("--cpus must be greater than 0");
        }
        if matches!(self.cpu_millicores, Some(0)) {
            bail!("--cpu-millicores must be greater than 0");
        }
        let _ = parse_env_pairs(&self.env_vars)?;
        let _ = parse_net_rules(&self.net_rules)?;
        if let Some(ref snap) = self.from_snapshot {
            stratabox_proto::id::validate_snapshot_id(snap).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        Ok(())
    }

    /// Build a [`CreateSandboxRequest`] from these CLI flags.
    pub fn to_create_request(&self) -> Result<CreateSandboxRequest> {
        self.validate()?;
        let env = parse_env_pairs(&self.env_vars)?;
        let network_rules = parse_net_rules(&self.net_rules)?;
        let from_snapshot_id = match &self.from_snapshot {
            Some(raw) => Some(
                stratabox_proto::id::validate_snapshot_id(raw)
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .to_string(),
            ),
            None => None,
        };

        Ok(CreateSandboxRequest {
            backend: self.backend.into(),
            container_image: self.image.clone(),
            base_layer: self.base_layer.clone(),
            workspace_layers: self.workspace_layers.clone(),
            toolkit_layers: self.toolkit_layers.clone(),
            memory_limit_mb: self.memory_mb,
            cpu_cores_limit: self.cpus,
            qos_class: self.qos.into(),
            gpu_mode: Default::default(),
            gpu_count: None,
            ttl_running_stop: self.ttl.unwrap_or(DEFAULT_TTL_RUNNING_STOP_SECS),
            ttl_max_lifetime: self.max_lifetime.unwrap_or(DEFAULT_TTL_MAX_LIFETIME_SECS),
            network_rules,
            custom_network_allowlist: self.allow_net.clone(),
            knowledge_cutoff: None,
            blocked_repos: Vec::new(),
            init_user: self.user.clone(),
            hardware_tags: self.hardware_tags.clone(),
            project_id: self.project_id.clone(),
            task_id: self.task_id.clone(),
            env,
            enable_docker_disk: self.enable_docker_disk,
            create_timeout_ms: None,
            idle_auto_pause_ms: self.idle_auto_pause_ms,
            scratch_quota_mb: self.scratch_quota_mb,
            cpu_millicores: self.cpu_millicores,
            dns_servers: self.dns_servers.clone(),
            apply_oci_config: true,
            from_snapshot_id,
            snapshot_restore_mode: self.restore_mode.map(Into::into),
            init_dirs: self.init_dirs.clone(),
        })
    }

    /// Build a [`CloneSnapshotRequest`] when `--from-snapshot` targets the dedicated clone route.
    pub fn to_clone_snapshot_request(&self) -> Result<CloneSnapshotRequest> {
        self.validate()?;
        let network_rules = parse_net_rules(&self.net_rules)?;
        Ok(CloneSnapshotRequest {
            restore_mode: self
                .restore_mode
                .map(Into::into)
                .unwrap_or(SnapshotRestoreMode::Auto),
            project_id: self.project_id.clone(),
            task_id: self.task_id.clone(),
            ttl_running_stop: self.ttl,
            ttl_max_lifetime: self.max_lifetime,
            network_rules,
            custom_network_allowlist: self.allow_net.clone(),
            qos_class: Some(self.qos.into()),
            idle_auto_pause_ms: self.idle_auto_pause_ms,
            knowledge_cutoff: None,
            blocked_repos: Vec::new(),
        })
    }

    /// Returns `true` when flags outside [`CloneSnapshotRequest`] (`-e`, `--init-dir`, `--dns`,
    /// or non-default `-u`) are set so snapshot creation should prefer `CreateSandboxRequest`.
    pub fn has_create_only_snapshot_overrides(&self) -> bool {
        !self.env_vars.is_empty()
            || !self.init_dirs.is_empty()
            || !self.dns_servers.is_empty()
            || self.user != DEFAULT_INIT_USER
    }

    /// Infer [`GpuMode`] for stateless `FnCall` invocations from `--hardware-tag` values.
    pub fn infer_fncall_gpu_mode(&self) -> GpuMode {
        if self
            .hardware_tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case("mig") || t.eq_ignore_ascii_case("exclusive_mig"))
        {
            GpuMode::ExclusiveMig
        } else if self
            .hardware_tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case("gpu"))
        {
            GpuMode::Shared
        } else {
            GpuMode::None
        }
    }
}

/// CLI arguments for `stratabox run`.
#[derive(Debug, Clone, Args)]
pub struct SandboxRunArgs {
    #[command(flatten)]
    pub create: SandboxCreateArgs,

    /// Provision sandbox in background (starting trailing `COMMAND` asynchronously if supplied).
    #[arg(short = 'd', long = "detach", default_value_t = false)]
    pub detach: bool,

    /// Automatically stop and remove the sandbox on exit, error, or `Ctrl-C`.
    #[arg(long = "rm", default_value_t = false)]
    pub rm: bool,

    /// Stream real-time interactive `stdin`/`stdout`/`stderr` (defaults to `/bin/sh` if no command).
    #[arg(short = 'i', long = "interactive", default_value_t = false)]
    pub interactive: bool,

    /// Working directory inside the sandbox for command execution.
    #[arg(long = "cwd")]
    pub cwd: Option<String>,

    /// Stateful Chronus session identifier (default `default`).
    #[arg(long = "session-id", default_value = DEFAULT_SESSION_ID)]
    pub session_id: String,

    /// Command execution timeout in seconds (default `300`).
    #[arg(long = "timeout-secs", default_value_t = 300)]
    pub timeout_secs: u64,

    /// Boot an ephemeral in-process Edge node on `127.0.0.1:0` (daemonless standalone mode).
    #[arg(long = "local", default_value_t = false)]
    pub local: bool,

    /// Optional persistent working directory on `ext4` for `--local` mode.
    #[arg(long = "work-dir")]
    pub work_dir: Option<PathBuf>,

    /// Optional explicit path to static `stratabox-agent` binary for `--local` mode.
    #[arg(long = "agent-bin")]
    pub agent_bin: Option<PathBuf>,

    /// Firecracker jailer & snapshot settings for `--local` mode.
    #[command(flatten)]
    pub firecracker: FirecrackerCliArgs,

    /// Command and arguments to execute inside the sandbox.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub cmd: Vec<String>,
}

impl SandboxRunArgs {
    /// Validate flag combinations and nested creation arguments before starting work.
    pub fn validate(&self) -> Result<()> {
        self.create.validate()?;

        if self.detach {
            if self.rm {
                bail!("invalid flag combination: --detach (-d) cannot be used with --rm");
            }
            if self.interactive {
                bail!("invalid flag combination: --detach (-d) cannot be used with --interactive (-i)");
            }
            if self.local {
                bail!("invalid flag combination: --detach (-d) cannot be used with --local");
            }
        }

        if self.create.backend == BackendArg::FnCall {
            if self.detach {
                bail!("invalid flag combination: --detach (-d) is not supported with --backend fncall");
            }
            if self.interactive {
                bail!("invalid flag combination: --interactive (-i) is not supported with --backend fncall");
            }
            if self.create.from_snapshot.is_some() {
                bail!("invalid flag combination: --from-snapshot is not supported with --backend fncall");
            }
            if self.cmd.is_empty() {
                bail!("--backend fncall requires a command to execute");
            }
        }

        if !self.local && !self.detach && !self.interactive && self.cmd.is_empty() {
            bail!(
                "stratabox run requires a COMMAND, -i/--interactive, -d/--detach, or --local (use 'stratabox create' to provision an idle sandbox)"
            );
        }

        Ok(())
    }
}

/// Parse repeatable `KEY=VALUE` environment variable flags into a sorted map.
pub fn parse_env_pairs(raw: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for item in raw {
        let (k, v) = item
            .split_once('=')
            .with_context(|| format!("invalid --env '{item}'; expected KEY=VALUE"))?;
        if k.trim().is_empty() {
            bail!("environment variable name in --env '{item}' must not be empty");
        }
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

/// Parse repeatable `--net-rule NAME=true|false` flags into a sorted map.
pub fn parse_net_rules(raw: &[String]) -> Result<BTreeMap<String, bool>> {
    let mut map = BTreeMap::new();
    for item in raw {
        let (name_raw, val_raw) = item
            .split_once('=')
            .with_context(|| format!("invalid --net-rule '{item}'; expected NAME=true|false"))?;
        let name = name_raw.trim();
        if name.is_empty() {
            bail!("rule name in --net-rule '{item}' must not be empty");
        }
        let enabled = match val_raw.trim().to_ascii_lowercase().as_str() {
            "true" => true,
            "false" => false,
            _ => bail!("invalid boolean value in --net-rule '{item}'; expected NAME=true|false"),
        };
        map.insert(name.to_string(), enabled);
    }
    Ok(map)
}
