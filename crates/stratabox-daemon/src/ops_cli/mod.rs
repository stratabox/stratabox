//! Unified CLI command tree and HTTP ops client shared by `stratabox` and `stratabox-daemon`.

mod args;
pub mod completion;
mod daemon_cmd;
pub mod lifecycle_cmd;
mod logging;
mod remote_cmd;
mod render;
pub mod sandbox_cmd;
pub mod snapshot_cmd;
pub mod ssh_cmd;
#[cfg(test)]
mod tests;

pub use args::{
    build_cli_command, join_exec_command, normalize_exit_code, parse_cli_from, Cli, Commands,
    FirecrackerCliArgs, LogFormat, DEFAULT_CLI_ENDPOINT,
};
pub use completion::{
    complete_cli_words, render_completion_script, CompletionCandidate, CompletionShell,
};
pub use lifecycle_cmd::{
    ForkArgs, InspectArgs, PauseArgs, ResumeArgs, SnapshotKindArg, SnapshotSubcommand,
};
pub use logging::{build_tracing_subscriber, init_tracing_with_format};
pub use remote_cmd::encode_layer_id_path;
pub use render::{
    format_bytes_human, render_fleet_dashboard, render_layers_table, FleetDashboardPayload,
    FleetEdgeView, LayerListItem,
};
pub use sandbox_cmd::{BackendArg, QosArg, RestoreModeArg, SandboxCreateArgs, SandboxRunArgs};
pub use ssh_cmd::{
    query_winsize_fd, run_ssh_session_headless, RawTermGuard, SandboxSubcommand, SshArgs,
};

use crate::doctor::{render_doctor_report, run_host_doctor};
use crate::layer_cli::{execute_layer_command, LayerCommand};
use anyhow::{Context, Result};
use clap::FromArgMatches;
use completion::{run_complete_engine_command, run_completion_command};
use daemon_cmd::{
    enter_private_mount_namespace, run_bench_command, run_cluster_command, run_control_command,
    run_edge_command,
};
use lifecycle_cmd::{
    run_fork_command, run_inspect_command, run_pause_command, run_resume_command,
    run_snapshot_command,
};
use remote_cmd::{
    run_exec_command, run_fleet_command, run_layer_ls_command, run_layer_rm_command,
    run_ps_command, run_rm_command,
};
use sandbox_cmd::{run_create_command, run_sandbox_command};
use ssh_cmd::run_ssh_command;
use std::process::ExitCode;

/// Top-level `fn main() -> ExitCode` wrapper shared by both `stratabox` and `stratabox-daemon`.
pub fn run_binary_entrypoint(bin_name: &'static str) -> ExitCode {
    match run_cli_with_name(bin_name) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(normalize_exit_code(code)),
        Err(err) => {
            eprintln!("Error: {err:?}");
            ExitCode::FAILURE
        }
    }
}

/// Entrypoint shared by `stratabox` (`cli_main.rs`) and `stratabox-daemon` (`main.rs`).
///
/// Returns the desired process exit code (`0` on success, remote command exit code for `exec`,
/// `1` when `doctor` detects any `FAIL`).
pub fn run_cli_with_name(bin_name: &'static str) -> Result<i32> {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if raw_args.get(1).and_then(|a| a.to_str()) == Some("__complete") {
        let words: Vec<String> = raw_args[2..]
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        run_complete_engine_command(bin_name, &words);
        return Ok(0);
    }
    let matches = build_cli_command(bin_name).get_matches_from(raw_args);
    let cli = Cli::from_arg_matches(&matches).map_err(|e| anyhow::anyhow!("{e}"))?;
    execute_cli(bin_name, cli)
}

fn execute_cli(bin_name: &'static str, cli: Cli) -> Result<i32> {
    // Handle shell completion generation and `__complete` before tracing subscriber initialization
    // so `RUST_LOG` never pollutes stdout/stderr during `eval "$(stratabox completion ...)"` or Tab.
    match &cli.command {
        Commands::Completion { shell } => {
            run_completion_command(bin_name, *shell);
            return Ok(0);
        }
        Commands::Complete { words } => {
            run_complete_engine_command(bin_name, words);
            return Ok(0);
        }
        _ => {}
    }

    match &cli.command {
        Commands::Cluster { .. } | Commands::Edge { .. } | Commands::Bench { .. } => {
            enter_private_mount_namespace()?;
        }
        Commands::Run(run_args) => {
            run_args.validate()?;
            if run_args.local {
                enter_private_mount_namespace()?;
            }
        }
        Commands::Layer { subcommand } if subcommand.needs_private_mount_ns() => {
            let _ = enter_private_mount_namespace();
        }
        _ => {}
    }

    let default_log = match &cli.command {
        Commands::Cluster { .. }
        | Commands::Control { .. }
        | Commands::Edge { .. }
        | Commands::Bench { .. } => "info",
        Commands::Layer { subcommand } if !subcommand.is_remote() => "info",
        _ => "warn",
    };
    init_tracing_with_format(default_log, cli.log_format);

    match cli.command {
        Commands::Doctor { json } => {
            let report = run_host_doctor();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", render_doctor_report(&report));
            }
            Ok(report.exit_code())
        }
        Commands::Layer { subcommand } if !subcommand.is_remote() => {
            execute_layer_command(subcommand)?;
            Ok(0)
        }
        other => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("failed building multi-threaded Tokio runtime")?;
            runtime.block_on(run_async_command(other))
        }
    }
}

async fn run_async_command(command: Commands) -> Result<i32> {
    match command {
        Commands::Cluster {
            listen,
            edges,
            include_tight_edge,
            root_token,
            poll_interval_ms,
            work_dir,
            service_rules,
            agent_bin,
            firecracker,
            ready_file,
        } => {
            run_cluster_command(
                listen,
                edges,
                include_tight_edge,
                root_token,
                poll_interval_ms,
                work_dir,
                service_rules,
                agent_bin,
                firecracker,
                ready_file,
            )
            .await
        }
        Commands::Control {
            listen,
            seed_edges,
            root_token,
            poll_interval_ms,
            placement_k,
            ready_file,
        } => {
            run_control_command(
                listen,
                seed_edges,
                root_token,
                poll_interval_ms,
                placement_k,
                ready_file,
            )
            .await
        }
        Commands::Edge {
            edge_id,
            listen,
            public_endpoint,
            work_dir,
            shared_3fs_dir,
            base_erofs,
            is_cloud,
            max_sandboxes,
            memory_mb,
            cpu_cores,
            pids_max,
            hardware_tags,
            service_rules,
            agent_bin,
            firecracker,
            ready_file,
        } => {
            run_edge_command(
                edge_id,
                listen,
                public_endpoint,
                work_dir,
                shared_3fs_dir,
                base_erofs,
                is_cloud,
                max_sandboxes,
                memory_mb,
                cpu_cores,
                pids_max,
                hardware_tags,
                service_rules,
                agent_bin,
                firecracker,
                ready_file,
            )
            .await
        }
        Commands::Doctor { .. } => unreachable!("handled synchronously before Tokio startup"),
        Commands::Fleet {
            endpoint,
            token,
            json,
        } => {
            run_fleet_command(endpoint, token, json).await?;
            Ok(0)
        }
        Commands::Layer { subcommand } => match subcommand {
            LayerCommand::Ls {
                endpoint,
                token,
                kind,
                prefix,
                json,
            } => {
                run_layer_ls_command(endpoint, token, kind, prefix, json).await?;
                Ok(0)
            }
            LayerCommand::Rm {
                force,
                endpoint,
                token,
                json,
                layer_ids,
            } => {
                run_layer_rm_command(force, endpoint, token, json, layer_ids).await?;
                Ok(0)
            }
            _ => unreachable!("local layer commands are handled before Tokio startup"),
        },
        Commands::Ps {
            endpoint,
            token,
            project_id,
            state,
            backend,
            all,
            json,
        } => {
            run_ps_command(endpoint, token, project_id, state, backend, all, json).await?;
            Ok(0)
        }
        Commands::Exec {
            sandbox_id,
            cwd,
            user,
            timeout_secs,
            session_id,
            env_vars,
            endpoint,
            token,
            json,
            cmd,
        } => {
            run_exec_command(
                sandbox_id,
                cwd,
                user,
                timeout_secs,
                session_id,
                env_vars,
                endpoint,
                token,
                json,
                cmd,
            )
            .await
        }
        Commands::Rm {
            force,
            project_id,
            json,
            endpoint,
            token,
            sandbox_ids,
        } => {
            run_rm_command(force, project_id, json, endpoint, token, sandbox_ids).await?;
            Ok(0)
        }
        Commands::Inspect(args) => {
            run_inspect_command(args).await?;
            Ok(0)
        }
        Commands::Pause(args) => {
            run_pause_command(args).await?;
            Ok(0)
        }
        Commands::Resume(args) => {
            run_resume_command(args).await?;
            Ok(0)
        }
        Commands::Fork(args) => {
            run_fork_command(args).await?;
            Ok(0)
        }
        Commands::Snapshot { subcommand } => {
            run_snapshot_command(subcommand).await?;
            Ok(0)
        }
        Commands::Bench {
            output,
            json_out,
            work_dir,
            agent_bin,
        } => run_bench_command(output, json_out, work_dir, agent_bin).await,
        Commands::Create(args) => run_create_command(*args).await,
        Commands::Run(args) => run_sandbox_command(*args).await,
        Commands::Ssh(args) => run_ssh_command(args).await,
        Commands::Sandbox { subcommand } => match subcommand {
            SandboxSubcommand::Ssh(args) => run_ssh_command(args).await,
        },
        Commands::Completion { .. } | Commands::Complete { .. } => {
            unreachable!("handled synchronously before Tokio startup")
        }
    }
}
