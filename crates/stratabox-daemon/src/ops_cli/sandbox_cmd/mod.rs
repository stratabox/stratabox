//! Direct sandbox provisioning and execution commands (`stratabox create` & `stratabox run`).

mod args;
mod client;
mod stream;

pub use args::{
    parse_env_pairs, parse_net_rules, BackendArg, QosArg, RestoreModeArg, SandboxCreateArgs,
    SandboxRunArgs,
};

use super::args::{join_exec_command, normalize_exit_code};
use crate::bootstrap::cleanup_process_bootstrap_cache;
use crate::node::{EdgeNodeConfig, RunningEdgeNode};
use anyhow::Result;
use client::EndpointClient;
use serde::Serialize;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use stratabox_proto::constants::{DEFAULT_MAX_STDOUT_BYTES, DEFAULT_TTL_RUNNING_STOP_SECS};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, ExecRequest, ExecResponse, FnCallInvokeRequest, StreamStartRequest,
};
use stream::{run_interactive_stream, wait_for_interrupt_signal};

#[derive(Serialize)]
struct RunExecJsonOutput<'a> {
    sandbox_id: &'a SandboxId,
    #[serde(flatten)]
    exec: &'a ExecResponse,
}

/// Execute `stratabox create`, printing either `sandbox_id` or pretty `SandboxInfo` JSON.
pub(crate) async fn run_create_command(args: SandboxCreateArgs) -> Result<i32> {
    args.validate()?;
    let timeout_secs = args
        .ttl
        .unwrap_or(DEFAULT_TTL_RUNNING_STOP_SECS)
        .clamp(60, 300);
    let client = EndpointClient::new(&args.endpoint, args.token.clone(), timeout_secs)?;
    let info = client.create_sandbox(&args).await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&info)?);
    } else {
        println!("{}", info.sandbox_id);
    }
    Ok(0)
}

/// Execute `stratabox run` across remote Control Plane, standalone Edge, or `--local` daemonless mode.
pub(crate) async fn run_sandbox_command(args: SandboxRunArgs) -> Result<i32> {
    args.validate()?;

    if args.local {
        return run_local_sandbox_command(args).await;
    }

    let http_timeout = args.timeout_secs.saturating_add(30).max(60);
    let client = Arc::new(EndpointClient::new(
        &args.create.endpoint,
        args.create.token.clone(),
        http_timeout,
    )?);
    execute_run_with_client(client, &args, None).await
}

async fn run_local_sandbox_command(mut args: SandboxRunArgs) -> Result<i32> {
    let (fc_jailer, fc_snapshots) = args.firecracker.clone().into_configs()?;
    let mut edge_cfg = EdgeNodeConfig::new_ephemeral("local");
    edge_cfg.listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    if let Some(wd) = args.work_dir.clone() {
        edge_cfg.work_dir = wd;
        edge_cfg.clean_work_dir_on_drop = false;
    }
    edge_cfg.agent_binary_path = args.agent_bin.clone();
    edge_cfg.firecracker_jailer = fc_jailer;
    edge_cfg.firecracker_snapshots = fc_snapshots;
    edge_cfg.supported_backends = BackendKind::ALL.to_vec();
    if !args.create.hardware_tags.is_empty() {
        edge_cfg.hardware_tags = args.create.hardware_tags.clone();
    }
    if args.create.backend == BackendArg::FnCall {
        edge_cfg.fncall_pool_size = 2;
        edge_cfg.warm_python_workers = 1;
    } else {
        edge_cfg.fncall_pool_size = 1;
        edge_cfg.warm_python_workers = 0;
    }

    let mut node = RunningEdgeNode::start(edge_cfg).await?;
    let local_endpoint = node.endpoint().to_string();
    args.create.endpoint = local_endpoint.clone();

    let http_timeout = args.timeout_secs.saturating_add(30).max(60);
    let client_res = EndpointClient::new(&local_endpoint, args.create.token.clone(), http_timeout);
    let result = match client_res {
        Ok(c) => {
            c.force_edge_mode();
            execute_run_with_client(Arc::new(c), &args, Some(&local_endpoint)).await
        }
        Err(err) => Err(err),
    };

    // Always shut down the in-process Edge node cleanly before returning.
    node.shutdown().await;
    cleanup_process_bootstrap_cache();
    result
}

async fn execute_run_with_client(
    client: Arc<EndpointClient>,
    args: &SandboxRunArgs,
    local_endpoint: Option<&str>,
) -> Result<i32> {
    if args.create.backend == BackendArg::FnCall {
        return execute_fncall_run(&client, args).await;
    }

    let info = client.create_sandbox(&args.create).await?;
    let sandbox_id = info.sandbox_id.to_string();

    // 1. Detached background mode (`-d, --detach`).
    if args.detach {
        if !args.cmd.is_empty() {
            let env = parse_env_pairs(&args.create.env_vars)?;
            let start_req = StreamStartRequest {
                session_id: args.session_id.clone(),
                cmd: join_exec_command(&args.cmd),
                cwd: args.cwd.clone(),
                env,
                user: Some(args.create.user.clone()),
                pty: false,
                max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
            };
            if let Err(err) = client.stream_start(&sandbox_id, &start_req).await {
                client.delete_sandbox_best_effort(&sandbox_id).await;
                return Err(err);
            }
        }
        if args.create.json {
            println!("{}", serde_json::to_string_pretty(&info)?);
        } else {
            println!("{}", info.sandbox_id);
        }
        return Ok(0);
    }

    let should_cleanup_sandbox = args.rm || args.local;

    // 2. `--local` hold-open mode when neither `-i` nor `cmd` was supplied.
    if args.local && !args.interactive && args.cmd.is_empty() {
        if args.create.json {
            println!("{}", serde_json::to_string_pretty(&info)?);
        } else {
            println!(
                "Sandbox {} ({}) running on local edge {}",
                info.sandbox_id,
                info.backend,
                local_endpoint.unwrap_or(&args.create.endpoint)
            );
            eprintln!("Press Ctrl+C to stop sandbox and shut down local edge...");
        }
        wait_for_interrupt_signal().await;
        client.delete_sandbox_best_effort(&sandbox_id).await;
        return Ok(0);
    }

    // 3. Real-time interactive streaming session (`-i, --interactive`).
    if args.interactive {
        let stream_res = run_interactive_stream(Arc::clone(&client), &sandbox_id, args).await;
        if should_cleanup_sandbox {
            client.delete_sandbox_best_effort(&sandbox_id).await;
        }
        return stream_res;
    }

    // 4. Synchronous foreground command execution (`POST .../sandboxes/{id}/exec`).
    let env = match parse_env_pairs(&args.create.env_vars) {
        Ok(env) => env,
        Err(err) => {
            if should_cleanup_sandbox {
                client.delete_sandbox_best_effort(&sandbox_id).await;
            }
            return Err(err);
        }
    };

    let exec_req = ExecRequest {
        session_id: args.session_id.clone(),
        cmd: join_exec_command(&args.cmd),
        cwd: args.cwd.clone(),
        env,
        user: Some(args.create.user.clone()),
        timeout_ms: args.timeout_secs.max(1).saturating_mul(1000),
        ..ExecRequest::default()
    };

    let exec_outcome = tokio::select! {
        biased;
        _ = wait_for_interrupt_signal() => None,
        res = client.exec_sandbox(&sandbox_id, &exec_req) => Some(res),
    };

    let exit_result = match exec_outcome {
        None => Ok(130),
        Some(Err(err)) => Err(err),
        Some(Ok(parsed)) => {
            if args.create.json {
                let payload = RunExecJsonOutput {
                    sandbox_id: &info.sandbox_id,
                    exec: &parsed,
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                if !parsed.stdout.is_empty() {
                    let mut stdout = std::io::stdout().lock();
                    let _ = stdout.write_all(parsed.stdout.as_bytes());
                    let _ = stdout.flush();
                }
                if !parsed.stderr.is_empty() {
                    let mut stderr = std::io::stderr().lock();
                    let _ = stderr.write_all(parsed.stderr.as_bytes());
                    let _ = stderr.flush();
                }
            }
            Ok(i32::from(normalize_exit_code(parsed.exit_code)))
        }
    };

    if should_cleanup_sandbox {
        client.delete_sandbox_best_effort(&sandbox_id).await;
    }
    exit_result
}

async fn execute_fncall_run(client: &EndpointClient, args: &SandboxRunArgs) -> Result<i32> {
    let env = parse_env_pairs(&args.create.env_vars)?;
    let (language, code, run_cmd, use_warm_python) = if args.cmd.len() == 3
        && matches!(args.cmd[0].as_str(), "python" | "python3")
        && args.cmd[1] == "-c"
    {
        ("python".to_string(), args.cmd[2].clone(), None, true)
    } else {
        (
            "sh".to_string(),
            String::new(),
            Some(join_exec_command(&args.cmd)),
            false,
        )
    };

    let req = FnCallInvokeRequest {
        language,
        code,
        files: Default::default(),
        files_b64: Default::default(),
        compile_cmd: None,
        run_cmd,
        stdin: None,
        use_warm_python,
        gpu_mode: args.create.infer_fncall_gpu_mode(),
        timeout_ms: args.timeout_secs.max(1).saturating_mul(1000),
        max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
        project_id: args.create.project_id.clone(),
        task_id: args.create.task_id.clone(),
        env,
        return_workspace_files: false,
    };

    let resp = client.invoke_fncall(&req).await?;
    if args.create.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        if !resp.stdout.is_empty() {
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(resp.stdout.as_bytes());
            let _ = stdout.flush();
        }
        if !resp.stderr.is_empty() {
            let mut stderr = std::io::stderr().lock();
            let _ = stderr.write_all(resp.stderr.as_bytes());
            let _ = stderr.flush();
        }
    }
    Ok(i32::from(normalize_exit_code(resp.exit_code)))
}

#[cfg(test)]
mod tests {
    use crate::ops_cli::{parse_cli_from, Commands};
    use stratabox_proto::models::{BackendKind, QoSClass, SnapshotRestoreMode};

    #[test]
    fn parses_create_and_run_flags_short_codes_and_trailing_commands() {
        let cli = parse_cli_from(
            "stratabox",
            [
                "stratabox",
                "create",
                "-b",
                "uvm",
                "--image",
                "alpine:3.20",
                "--base-layer",
                "base:default",
                "-w",
                "ws/repo-a:v1",
                "--workspace-layer",
                "ws/repo-b:v2",
                "--toolkit-layer",
                "tk/grader:v1",
                "-m",
                "2048",
                "-c",
                "2",
                "--cpu-millicores",
                "1500",
                "--qos",
                "ls",
                "--ttl",
                "120",
                "--max-lifetime",
                "3600",
                "--idle-auto-pause-ms",
                "15000",
                "--scratch-quota-mb",
                "512",
                "-u",
                "nobody",
                "-e",
                "FOO=bar",
                "--env",
                "EMPTY=",
                "--init-dir",
                "/logs",
                "--enable-docker-disk",
                "--allow-net",
                "1.1.1.1/32:443",
                "--net-rule",
                "pypi=true",
                "--net-rule",
                "npm=false",
                "--dns",
                "1.1.1.1",
                "--hardware-tag",
                "kvm",
                "--project-id",
                "proj-alpha",
                "--task-id",
                "task-42",
                "--from-snapshot",
                "snap-v1",
                "--restore-mode",
                "eager",
                "--endpoint",
                "http://127.0.0.1:19001",
                "--token",
                "tok-xyz",
                "--json",
            ],
        )
        .expect("parse stratabox create");

        let Commands::Create(create_args) = cli.command else {
            panic!("expected Commands::Create");
        };
        assert!(create_args.json);
        assert_eq!(create_args.endpoint, "http://127.0.0.1:19001");
        assert_eq!(create_args.token, "tok-xyz");
        assert!(create_args.has_create_only_snapshot_overrides());

        let req = create_args.to_create_request().unwrap();
        assert_eq!(req.backend, BackendKind::MicroVm);
        assert_eq!(req.container_image.as_deref(), Some("alpine:3.20"));
        assert_eq!(req.base_layer.as_deref(), Some("base:default"));
        assert_eq!(req.workspace_layers, vec!["ws/repo-a:v1", "ws/repo-b:v2"]);
        assert_eq!(req.toolkit_layers, vec!["tk/grader:v1"]);
        assert_eq!(req.memory_limit_mb, 2048);
        assert_eq!(req.cpu_cores_limit, 2);
        assert_eq!(req.cpu_millicores, Some(1500));
        assert_eq!(req.qos_class, QoSClass::LS);
        assert_eq!(req.ttl_running_stop, 120);
        assert_eq!(req.ttl_max_lifetime, 3600);
        assert_eq!(req.idle_auto_pause_ms, Some(15_000));
        assert_eq!(req.scratch_quota_mb, Some(512));
        assert_eq!(req.init_user, "nobody");
        assert_eq!(req.env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(req.env.get("EMPTY").map(String::as_str), Some(""));
        assert_eq!(req.init_dirs, vec!["/logs"]);
        assert!(req.enable_docker_disk);
        assert_eq!(req.custom_network_allowlist, vec!["1.1.1.1/32:443"]);
        assert_eq!(req.network_rules.get("pypi"), Some(&true));
        assert_eq!(req.network_rules.get("npm"), Some(&false));
        assert_eq!(req.dns_servers, vec!["1.1.1.1"]);
        assert_eq!(req.hardware_tags, vec!["kvm"]);
        assert_eq!(req.project_id.as_deref(), Some("proj-alpha"));
        assert_eq!(req.task_id.as_deref(), Some("task-42"));
        assert_eq!(req.from_snapshot_id.as_deref(), Some("snap-v1"));
        assert_eq!(req.snapshot_restore_mode, Some(SnapshotRestoreMode::File));

        for (code, expected) in [
            ("ctr", BackendKind::Container),
            ("container", BackendKind::Container),
            ("uvm", BackendKind::MicroVm),
            ("microvm", BackendKind::MicroVm),
            ("vm", BackendKind::FullVm),
            ("fullvm", BackendKind::FullVm),
            ("fn", BackendKind::FnCall),
            ("fncall", BackendKind::FnCall),
        ] {
            let parsed = parse_cli_from("stratabox", ["stratabox", "create", "-b", code]).unwrap();
            let Commands::Create(c) = parsed.command else {
                panic!("expected Create");
            };
            assert_eq!(BackendKind::from(c.backend), expected);
        }

        // Both `stratabox run --rm echo -n hi` and `stratabox run --rm -- echo -n hi` work seamlessly.
        for argv in [
            vec!["stratabox", "run", "--rm", "echo", "-n", "hi"],
            vec!["stratabox", "run", "--rm", "--", "echo", "-n", "hi"],
        ] {
            let parsed = parse_cli_from("stratabox", argv).unwrap();
            let Commands::Run(r) = parsed.command else {
                panic!("expected Run");
            };
            assert!(r.rm);
            assert_eq!(r.cmd, vec!["echo", "-n", "hi"]);
            r.validate().unwrap();
        }
    }

    #[test]
    fn rejects_invalid_run_and_create_flag_combinations() {
        let bad_cases: &[&[&str]] = &[
            &["stratabox", "run", "-d", "--rm", "echo", "hi"],
            &["stratabox", "run", "-d", "-i"],
            &["stratabox", "run", "-d", "--local", "echo", "hi"],
            &["stratabox", "run", "-b", "fncall", "-d", "echo", "hi"],
            &["stratabox", "run", "-b", "fncall", "-i"],
            &["stratabox", "run", "-b", "fncall"],
            &["stratabox", "run"],
            &["stratabox", "create", "-e", "MISSING_EQUALS"],
            &["stratabox", "create", "-e", "=val"],
            &["stratabox", "create", "--net-rule", "pypi=maybe"],
            &["stratabox", "create", "--from-snapshot", "../escape"],
            &["stratabox", "create", "-m", "0"],
            &["stratabox", "create", "-c", "0"],
            &["stratabox", "create", "--cpu-millicores", "0"],
        ];

        for argv in bad_cases {
            let cli = parse_cli_from("stratabox", *argv).expect("clap parse");
            let res = match cli.command {
                Commands::Create(c) => c.validate(),
                Commands::Run(r) => r.validate(),
                other => panic!("unexpected command: {other:?}"),
            };
            assert!(res.is_err(), "expected validation error for {argv:?}");
        }
    }
}
