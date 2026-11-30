//! Clap CLI argument definitions, exit-code normalization, and POSIX shell quoting helpers.

use super::completion::CompletionShell;
use super::lifecycle_cmd::{
    ForkArgs, InspectArgs, PauseArgs, ResumeArgs, SnapshotSubcommand,
};
use super::sandbox_cmd::{SandboxCreateArgs, SandboxRunArgs};
use super::ssh_cmd::{SandboxSubcommand, SshArgs};
use crate::layer_cli::LayerCommand;
use anyhow::Result;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use stratabox_control::DEFAULT_ROOT_TOKEN;
use stratabox_proto::constants::DEFAULT_SESSION_ID;
use stratabox_sandbox::{
    default_firecracker_jailer_path, FirecrackerJailerConfig, FirecrackerSnapshotConfig,
    JailerMode, DEFAULT_JAILER_CHROOT_BASE_DIR, DEFAULT_JAILER_GID, DEFAULT_JAILER_UID,
};

pub const DEFAULT_CLI_ENDPOINT: &str = "http://127.0.0.1:18080";

/// Structured log output format for `stratabox` / `stratabox-daemon`.
///
/// Configured globally via `--log-format <text|json>` or `STRATABOX_LOG_FORMAT` (default: `text`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum LogFormat {
    /// Human-readable compact plain-text log lines (default)
    #[default]
    Text,
    /// Structured newline-delimited JSON log records
    Json,
}

impl std::fmt::Display for LogFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text => f.write_str("text"),
            Self::Json => f.write_str("json"),
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "stratabox",
    version,
    about = "StrataBox Control Plane, Edge Runtime, Host Doctor & Fleet Ops CLI"
)]
pub struct Cli {
    /// Log output format (`text` or `json`, env: `STRATABOX_LOG_FORMAT`).
    #[arg(
        long,
        global = true,
        env = "STRATABOX_LOG_FORMAT",
        value_enum,
        default_value_t = LogFormat::Text
    )]
    pub log_format: LogFormat,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Args)]
pub struct FirecrackerCliArgs {
    /// Firecracker jailer enforcement mode (`auto`, `required`, or `disabled`).
    #[arg(
        long,
        env = "STRATABOX_FIRECRACKER_JAILER_MODE",
        default_value = "auto"
    )]
    pub firecracker_jailer_mode: String,
    /// Optional path to Firecracker `jailer` binary (defaults to `var/firecracker/jailer` auto-discovery).
    #[arg(long, env = "STRATABOX_FIRECRACKER_JAILER")]
    pub firecracker_jailer_bin: Option<PathBuf>,
    /// Unprivileged UID used by Firecracker `jailer` (default `65534` / `nobody`).
    #[arg(
        long,
        env = "STRATABOX_FIRECRACKER_JAILER_UID",
        default_value_t = DEFAULT_JAILER_UID
    )]
    pub firecracker_jailer_uid: u32,
    /// Unprivileged GID used by Firecracker `jailer` (default `65534` / `nogroup`).
    #[arg(
        long,
        env = "STRATABOX_FIRECRACKER_JAILER_GID",
        default_value_t = DEFAULT_JAILER_GID
    )]
    pub firecracker_jailer_gid: u32,
    /// Host chroot base directory for Firecracker `jailer`.
    #[arg(
        long,
        env = "STRATABOX_FIRECRACKER_CHROOT_BASE",
        default_value = DEFAULT_JAILER_CHROOT_BASE_DIR
    )]
    pub firecracker_chroot_base: PathBuf,
    /// Enable dirty-page tracking and incremental `Diff` Firecracker snapshots.
    #[arg(
        long,
        env = "STRATABOX_FIRECRACKER_DIFF_SNAPSHOTS",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    pub firecracker_diff_snapshots: bool,
    /// Enable lazy demand-paged UFFD memory restore for Firecracker snapshots.
    #[arg(
        long,
        env = "STRATABOX_FIRECRACKER_SNAPSHOT_UFFD",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    pub firecracker_snapshot_uffd: bool,
}

impl FirecrackerCliArgs {
    pub(crate) fn into_configs(
        self,
    ) -> Result<(FirecrackerJailerConfig, FirecrackerSnapshotConfig)> {
        let mode = JailerMode::from_str(&self.firecracker_jailer_mode)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let jailer_bin = self
            .firecracker_jailer_bin
            .unwrap_or_else(default_firecracker_jailer_path);
        let jailer_cfg = FirecrackerJailerConfig {
            mode,
            jailer_bin,
            chroot_base_dir: self.firecracker_chroot_base,
            uid: self.firecracker_jailer_uid,
            gid: self.firecracker_jailer_gid,
            ..FirecrackerJailerConfig::default()
        };
        let snapshot_cfg = FirecrackerSnapshotConfig {
            enable_diff_snapshots: self.firecracker_diff_snapshots,
            enable_uffd_restore: self.firecracker_snapshot_uffd,
            ..FirecrackerSnapshotConfig::default()
        };
        Ok((jailer_cfg, snapshot_cfg))
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start a complete local multi-edge StrataBox cluster (`ControlPlane` + 1..N real `Edge` nodes).
    Cluster {
        /// Control-plane `ApiServer` listen address (`127.0.0.1:0` picks an ephemeral port).
        #[arg(long, default_value = "127.0.0.1:18080")]
        listen: SocketAddr,
        /// Number of standard high-capacity `Edge` nodes (`edge-01 .. edge-N`).
        #[arg(long, default_value_t = 2)]
        edges: usize,
        /// Also launch a tight-capacity `edge-tight` (`max_sandboxes = 1`) for `503` retry testing.
        #[arg(long, default_value_t = false)]
        include_tight_edge: bool,
        /// Root bootstrap bearer token configured in `IAM`.
        #[arg(long, default_value = DEFAULT_ROOT_TOKEN)]
        root_token: String,
        /// Watcher heartbeat poll interval in milliseconds.
        #[arg(long, default_value_t = 500)]
        poll_interval_ms: u64,
        /// Optional working directory on `ext4` (auto-created & cleaned on exit if omitted).
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Optional named firewall rules (`--service-rule pypi=10.233.0.0/16:19991`).
        #[arg(long = "service-rule")]
        service_rules: Vec<String>,
        /// Optional explicit path to `stratabox-agent` binary (defaults to static `x86_64-unknown-linux-musl` auto-detection or `STRATABOX_AGENT_BIN`).
        #[arg(long)]
        agent_bin: Option<PathBuf>,
        /// Firecracker jailer & snapshot settings.
        #[command(flatten)]
        firecracker: FirecrackerCliArgs,
        /// Write `ClusterReadyManifest` JSON atomically to this path once ready.
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },

    /// Start a standalone stateless Control Plane (`IAM` + `Watcher` + `PlacementEngine` + `ApiServer`).
    Control {
        /// Listen address (`127.0.0.1:18080` or `127.0.0.1:0`).
        #[arg(long, default_value = "127.0.0.1:18080")]
        listen: SocketAddr,
        /// Seed `Edge` base HTTP URLs (`--seed-edge http://127.0.0.1:19001`).
        #[arg(long = "seed-edge")]
        seed_edges: Vec<String>,
        /// Root bootstrap bearer token configured in `IAM`.
        #[arg(long, default_value = DEFAULT_ROOT_TOKEN)]
        root_token: String,
        /// Watcher heartbeat poll interval in milliseconds.
        #[arg(long, default_value_t = 500)]
        poll_interval_ms: u64,
        /// Power-of-k-Choices sample parameter `k`.
        #[arg(long, default_value_t = 2)]
        placement_k: usize,
        /// Write ready JSON (`{"endpoint": "...", "listen_addr": "..."}`) once listening.
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },

    /// Start a standalone node-local `Edge` daemon (`LinuxStorageProvider` + `LinuxSandboxRuntime`).
    Edge {
        /// Unique node identifier (`edge-01`).
        #[arg(long, default_value = "edge-01")]
        edge_id: String,
        /// Listen address (`127.0.0.1:19001` or `127.0.0.1:0`).
        #[arg(long, default_value = "127.0.0.1:19001")]
        listen: SocketAddr,
        /// Optional externally advertised HTTP URL.
        #[arg(long)]
        public_endpoint: Option<String>,
        /// Optional working directory on `ext4` (cleaned on exit if omitted).
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Optional shared 3FS directory for cross-edge layer sharing.
        #[arg(long)]
        shared_3fs_dir: Option<PathBuf>,
        /// Optional pre-built `base:default` `.erofs` image path.
        #[arg(long)]
        base_erofs: Option<PathBuf>,
        /// Mark this node as an elastic cloud-bursting node (`is_cloud = true`).
        #[arg(long, default_value_t = false)]
        is_cloud: bool,
        /// Hard node-local sandbox concurrency cap.
        #[arg(long, default_value_t = 64)]
        max_sandboxes: u32,
        /// Hard node-local memory admission cap in MiB.
        #[arg(long, default_value_t = 65536)]
        memory_mb: u64,
        /// Node CPU core capacity reported in heartbeats.
        #[arg(long, default_value_t = 16)]
        cpu_cores: u32,
        /// Default `pids.max` per container sandbox.
        #[arg(long, default_value_t = 256)]
        pids_max: u32,
        /// Optional explicit hardware capability tags (`--hardware-tag cpu --hardware-tag kvm`).
        #[arg(long = "hardware-tag")]
        hardware_tags: Vec<String>,
        /// Optional named firewall rules (`--service-rule pypi=10.233.0.0/16:19991`).
        #[arg(long = "service-rule")]
        service_rules: Vec<String>,
        /// Optional explicit path to `stratabox-agent` binary (defaults to static `x86_64-unknown-linux-musl` auto-detection or `STRATABOX_AGENT_BIN`).
        #[arg(long)]
        agent_bin: Option<PathBuf>,
        /// Firecracker jailer & snapshot settings.
        #[command(flatten)]
        firecracker: FirecrackerCliArgs,
        /// Write ready JSON (`{"edge_id": "...", "endpoint": "..."}`) once listening.
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },

    /// Run fast (< 1 s) non-destructive host diagnostics (kernel, cgroup v2, KVM, musl agent, hypervisors).
    Doctor {
        /// Output structured JSON report instead of aligned status lines.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Display live Edge fleet health, memory watermarks, sandbox counts, auto-pause reclamation & FnCall metrics (`GET /v1/watcher/fleet`).
    #[command(visible_alias = "status")]
    Fleet {
        /// Control-plane endpoint URL.
        #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
        endpoint: String,
        /// IAM bearer token.
        #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
        token: String,
        /// Output raw JSON instead of the formatted dashboard.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Build, import (`import` / `import-oci`), compact, or manage remote EROFS layers (`ls` / `rm`).
    Layer {
        #[command(subcommand)]
        subcommand: LayerCommand,
    },

    /// List sandboxes across a running StrataBox cluster (`GET /v1/sandboxes`).
    #[command(visible_alias = "list", alias = "ls")]
    Ps {
        /// Control-plane endpoint URL.
        #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
        endpoint: String,
        /// IAM bearer token.
        #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
        token: String,
        /// Optional IAM project ID filter.
        #[arg(long)]
        project_id: Option<String>,
        /// Optional lifecycle state filter (`RUNNING`, `PAUSED`, `STOPPED`, `FAILED`).
        #[arg(long)]
        state: Option<String>,
        /// Optional backend filter (`container`, `microvm`, `fullvm`).
        #[arg(long)]
        backend: Option<String>,
        /// Include stopped/failed terminal sandboxes.
        #[arg(short = 'a', long, default_value_t = false)]
        all: bool,
        /// Output raw JSON instead of an aligned table.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Execute a command inside a running (or auto-resumed) sandbox (`POST /v1/sandboxes/{id}/exec`).
    Exec {
        /// Target sandbox ID (`stratabox-<edge_id>-<code>-<uid>`).
        sandbox_id: String,
        /// Working directory inside the sandbox.
        #[arg(long)]
        cwd: Option<String>,
        /// Execution user inside the sandbox (e.g. `root`, `nobody`, `1000:1000`).
        #[arg(long)]
        user: Option<String>,
        /// Command execution timeout in seconds (default `60`).
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
        /// Stateful Chronus session identifier (default `default`).
        #[arg(long, default_value = DEFAULT_SESSION_ID)]
        session_id: String,
        /// Extra environment variables (`--env KEY=VAL`).
        #[arg(long = "env")]
        env_vars: Vec<String>,
        /// Control-plane endpoint URL.
        #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
        endpoint: String,
        /// IAM bearer token.
        #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
        token: String,
        /// Output raw JSON response instead of stdout/stderr streams.
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Command and arguments to execute (pass after `--`).
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },

    /// Stop and remove sandboxes by ID or by `--project-id` (`DELETE /v1/sandboxes`).
    #[command(visible_alias = "stop")]
    Rm {
        /// Ignore `404 Not Found` errors when removing individual sandbox IDs.
        #[arg(short = 'f', long, default_value_t = false)]
        force: bool,
        /// Stop all active sandboxes belonging to this IAM project (`DELETE /v1/sandboxes?project_id=...`).
        #[arg(long)]
        project_id: Option<String>,
        /// Output raw JSON response(s).
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Control-plane endpoint URL.
        #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
        endpoint: String,
        /// IAM bearer token.
        #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
        token: String,
        /// Positional sandbox IDs to stop.
        sandbox_ids: Vec<String>,
    },

    /// Inspect detailed metadata and telemetry for one or more sandboxes (`GET /v1/sandboxes/{id}`).
    Inspect(InspectArgs),

    /// Freeze one or more running sandboxes in place (`POST /v1/sandboxes/{id}/pause`).
    Pause(PauseArgs),

    /// Resume one or more paused sandboxes (`POST /v1/sandboxes/{id}/resume`).
    Resume(ResumeArgs),

    /// Fork `1..=64` parallel CoW child sandboxes from a live parent (`POST /v1/sandboxes/{id}/fork`).
    Fork(ForkArgs),

    /// Create, list, inspect, clone, or delete VM snapshot templates (`/v1/snapshots`).
    Snapshot {
        #[command(subcommand)]
        subcommand: SnapshotSubcommand,
    },

    /// Run all four quantitative benchmarks and write `benchmark_report.md`.
    Bench {
        /// Output Markdown report path.
        #[arg(long, default_value = "docs/benchmark_report.md")]
        output: PathBuf,
        /// Optional raw JSON metrics output path.
        #[arg(long)]
        json_out: Option<PathBuf>,
        /// Optional scratch directory on `ext4` (cleaned automatically when benchmarks complete).
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Optional explicit `stratabox-agent` binary path (defaults to static `x86_64-unknown-linux-musl` auto-detection or `STRATABOX_AGENT_BIN`).
        #[arg(long)]
        agent_bin: Option<PathBuf>,
    },

    /// Provision a new sandbox on a Control Plane or standalone Edge (`POST /v1/sandboxes`).
    Create(Box<SandboxCreateArgs>),

    /// Provision and run a command or interactive session inside a sandbox (`--rm`, `-d`, `-i`, `--local`).
    Run(Box<SandboxRunArgs>),

    /// Open an interactive full-duplex WebSocket PTY / SSH session into a sandbox (`GET /v1/sandboxes/{id}/pty`).
    Ssh(SshArgs),

    /// Sandbox lifecycle and interactive SSH operations (`stratabox sandbox ssh <id>`).
    Sandbox {
        #[command(subcommand)]
        subcommand: SandboxSubcommand,
    },

    /// Generate shell completion scripts (`bash`, `zsh`, `fish`, `powershell`).
    #[command(visible_alias = "completions")]
    Completion {
        /// Target shell (`bash`, `zsh`, `fish`, `powershell`).
        #[arg(value_enum)]
        shell: CompletionShell,
    },

    /// Internal dynamic completion helper invoked by shell completion scripts.
    #[command(
        name = "__complete",
        hide = true,
        disable_help_flag = true,
        disable_version_flag = true
    )]
    Complete {
        /// Partial command-line tokens after the binary name.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        words: Vec<String>,
    },
}

/// Build the clap [`clap::Command`] customized with `bin_name` (`"stratabox"` or `"stratabox-daemon"`).
pub fn build_cli_command(bin_name: &'static str) -> clap::Command {
    let about = if bin_name == "stratabox" {
        "StrataBox CLI — Sandbox Run/Create, Host Doctor, Fleet Dashboard, Layer Ops & Local Cluster"
    } else {
        "StrataBox Control Plane, Edge Runtime & Benchmark Daemon"
    };
    Cli::command()
        .name(bin_name)
        .bin_name(bin_name)
        .about(about)
}

/// Parse CLI arguments from an explicit iterator (used by tests and both binary entrypoints).
pub fn parse_cli_from<I, T>(bin_name: &'static str, itr: I) -> std::result::Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let raw_args: Vec<OsString> = itr.into_iter().map(Into::into).collect();
    if raw_args.get(1).and_then(|a| a.to_str()) == Some("__complete") {
        let words = raw_args[2..]
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        return Ok(Cli {
            log_format: LogFormat::Text,
            command: Commands::Complete { words },
        });
    }
    let matches = build_cli_command(bin_name).try_get_matches_from(raw_args)?;
    Cli::from_arg_matches(&matches)
}

/// Convert a signed process exit code (e.g. from `ExecResponse`) into a Unix `ExitCode` byte
/// without ever accidentally mapping a non-zero exit code to `0`.
pub fn normalize_exit_code(code: i32) -> u8 {
    if code == 0 {
        return 0;
    }
    if (1..=255).contains(&code) {
        return code as u8;
    }
    if code < 0 {
        let sig = code.unsigned_abs().clamp(1, 127) as u8;
        return 128u8.saturating_add(sig);
    }
    let low = (code & 0xff) as u8;
    if low == 0 {
        1
    } else {
        low
    }
}

/// Convert trailing CLI `cmd...` arguments into a single shell command string for `ExecRequest`.
pub fn join_exec_command(args: &[String]) -> String {
    if args.len() == 1 {
        return args[0].clone();
    }
    args.iter()
        .map(|arg| shell_quote_if_needed(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_quote_if_needed(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    let safe = arg.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'/' | b'-' | b'_' | b'.' | b':' | b'=' | b'+' | b'@' | b','
            )
    });
    if safe {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}
