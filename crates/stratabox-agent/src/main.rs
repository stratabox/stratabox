//! `stratabox-agent` binary entrypoint (`aether`, `chronus`, `sh`, and `printenv0`).

mod cli;

use anyhow::{bail, Context};
use cli::{
    load_and_apply_env_file, parse_cli_with_env, resolve_aether_args_from_env_map, Cli, Commands,
    ParseOutcome,
};
use std::path::Path;
use std::sync::Arc;
use stratabox_agent::builtin_sh::{print_env_nul, run_sh_cli_args};
use stratabox_agent::{
    run_chronus_on_fd, set_non_dumpable, AetherConfig, AetherServer, ChronusConfig,
    ChronusSpawnMode, ChronusWorker,
};
use tokio::net::UnixListener;

fn main() -> anyhow::Result<()> {
    // Multicall dispatch: if invoked as `sh` or `-sh`, enter the built-in static POSIX shell
    // directly on the main thread without constructing a Tokio runtime.
    let raw_args: Vec<String> = std::env::args().collect();
    if let Some(arg0) = raw_args.first() {
        let base = Path::new(arg0)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if base == "sh" || base == "-sh" {
            let code = run_sh_cli_args(&raw_args[1..], None);
            std::process::exit(code);
        }
    }

    // Single-threaded fast path for `printenv0` before starting Tokio worker threads.
    if raw_args.get(1).is_some_and(|s| s == "printenv0") && raw_args.len() == 2 {
        let _ = print_env_nul();
        return Ok(());
    }

    let mut cli = match parse_cli_with_env(&raw_args, |k| std::env::var(k).ok()) {
        Ok(ParseOutcome::Run(cli)) => cli,
        Ok(ParseOutcome::Help(text)) | Ok(ParseOutcome::Version(text)) => {
            println!("{text}");
            return Ok(());
        }
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };

    match &cli.command {
        Commands::Printenv0 => {
            let _ = print_env_nul();
            return Ok(());
        }
        Commands::Sh { state_fd, args } => {
            let code = run_sh_cli_args(args, *state_fd);
            std::process::exit(code);
        }
        _ => {}
    }

    // Load `--env-file` on the main thread before initializing tracing or the Tokio thread pool
    // so `std::env::set_var` is sound and spawned `chronus` workers inherit all variables.
    if let Commands::Aether {
        env_file: Some(ref path),
        ref mut default_cwd,
        ref mut init_user,
        ..
    } = cli.command
    {
        let loaded = load_and_apply_env_file(path)
            .with_context(|| format!("failed loading --env-file '{}'", path.display()))?;
        resolve_aether_args_from_env_map(&loaded, default_cwd, init_user);
    }

    // Prevent untrusted `uid=0` processes without `CAP_SYS_PTRACE` from inspecting
    // `/proc/<pid>/fd/*` or duplicating internal control sockets via `pidfd_getfd`.
    let _ = set_non_dumpable();

    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .try_init();

    // Use a bounded Tokio runtime instead of `#[tokio::main]` (`num_cpus` threads) so tight
    // cgroup `pids.max` budgets are respected:
    // - `chronus` runs on `current_thread` (1 OS thread per session).
    // - `aether` uses at most 2 worker threads, falling back to `current_thread` on `EAGAIN`.
    // - Exit via `process::exit` on runtime build failure so a half-built thread pool cannot
    //   deadlock in `futex_wait` while holding inherited IPC FDs open.
    let runtime = match &cli.command {
        Commands::Chronus { .. } | Commands::Sh { .. } | Commands::Printenv0 => {
            tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(4)
                .enable_all()
                .build()
        }
        Commands::Aether { .. } => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .or_else(|_| {
                tokio::runtime::Builder::new_current_thread()
                    .max_blocking_threads(2)
                    .enable_all()
                    .build()
            }),
    };

    let runtime = match runtime {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("stratabox-agent: failed building tokio runtime: {e}");
            std::process::exit(1);
        }
    };

    runtime.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Commands::Aether {
            unix_socket,
            listen_fd,
            vsock_port,
            vsock_cid,
            tcp_addr,
            serial_dev,
            reaper,
            init_user,
            default_cwd,
            env_file: _,
            in_process,
        } => {
            if unix_socket.is_none()
                && listen_fd.is_none()
                && vsock_port.is_none()
                && tcp_addr.is_none()
                && serial_dev.is_none()
            {
                bail!(
                    "stratabox-agent aether requires at least one transport flag \
                     (--unix-socket, --listen-fd, --vsock-port, --tcp-addr, or --serial-dev)"
                );
            }

            let spawn_mode = if in_process {
                ChronusSpawnMode::InProcess
            } else {
                match std::env::current_exe() {
                    Ok(exe) if exe.exists() => ChronusSpawnMode::Subprocess { agent_bin: exe },
                    _ => ChronusSpawnMode::InProcess,
                }
            };

            let server = AetherServer::new(AetherConfig {
                spawn_mode,
                init_user,
                default_cwd,
                enable_reaper: reaper,
            })
            .map_err(|e| anyhow::anyhow!("failed initializing aether server: {e}"))?;

            let mut tasks = tokio::task::JoinSet::new();

            if let Some(path) = unix_socket {
                let srv = Arc::clone(&server);
                tasks.spawn(async move {
                    srv.serve_unix_path(path)
                        .await
                        .context("aether unix-socket listener failed")
                });
            }

            if let Some(fd) = listen_fd {
                let srv = Arc::clone(&server);
                tasks.spawn(async move {
                    srv.serve_inherited_fd(fd)
                        .await
                        .with_context(|| format!("aether --listen-fd {fd} listener failed"))
                });
            }

            if let Some(port) = vsock_port {
                let srv = Arc::clone(&server);
                tasks.spawn(async move {
                    srv.serve_vsock(vsock_cid, port)
                        .await
                        .with_context(|| format!("aether vsock {vsock_cid}:{port} listener failed"))
                });
            }

            if let Some(addr) = tcp_addr {
                let srv = Arc::clone(&server);
                tasks.spawn(async move {
                    srv.serve_tcp(&addr)
                        .await
                        .with_context(|| format!("aether tcp {addr} listener failed"))
                });
            }

            if let Some(dev) = serial_dev {
                let srv = Arc::clone(&server);
                tasks.spawn(async move {
                    srv.serve_serial_device(dev)
                        .await
                        .context("aether serial-dev transport failed")
                });
            }

            let shutdown_tok = server.shutdown_token();
            let sigterm_srv = Arc::clone(&server);
            tokio::spawn(async move {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                    _ = shutdown_tok.cancelled() => return,
                }
                sigterm_srv.shutdown_token().cancel();
            });

            while let Some(joined) = tasks.join_next().await {
                joined.context("aether listener task panicked")??;
            }
            server.close_all_sessions().await;
            Ok(())
        }

        Commands::Chronus {
            session_id,
            ipc_fd,
            unix_socket,
            init_user,
            default_cwd,
        } => {
            let cfg = ChronusConfig {
                session_id,
                init_user,
                default_cwd,
                initial_env: None,
                enable_subreaper: true,
            };

            if let Some(fd) = ipc_fd {
                return run_chronus_on_fd(fd, cfg).await;
            }

            if let Some(sock_path) = unix_socket {
                let _ = std::fs::remove_file(&sock_path);
                let listener = UnixListener::bind(&sock_path)?;
                let worker = ChronusWorker::new(cfg)
                    .map_err(|e| anyhow::anyhow!("failed creating chronus worker: {e}"))?;
                let cancel_listener = worker.spawn_sigusr1_cancel_listener();
                let (stream, _) = listener.accept().await?;
                let serve_res = worker.serve_stream(stream).await;
                if let Some(h) = cancel_listener {
                    h.abort();
                }
                let _ = std::fs::remove_file(&sock_path);
                serve_res?;
                return Ok(());
            }

            bail!("stratabox-agent chronus requires --ipc-fd <fd> or --unix-socket <path>");
        }
        Commands::Sh { state_fd, args } => {
            let code = run_sh_cli_args(&args, state_fd);
            std::process::exit(code);
        }
        Commands::Printenv0 => {
            let _ = print_env_nul();
            Ok(())
        }
    }
}
