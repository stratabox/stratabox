//! Interactive WebSocket PTY / SSH client (`stratabox ssh <sandbox_id> [cmd...]` and
//! `stratabox sandbox ssh <sandbox_id> [cmd...]`).
//!
//! Features:
//! - RFC 6455 WebSocket client over `tokio::net::TcpStream` + `stratabox_proto::ws` (supporting both
//!   `ApiServer` `/v1/sandboxes/{id}/pty` and standalone `EdgeDaemon` `/v1/edge/sandboxes/{id}/pty`).
//! - Strict RAII [`RawTermGuard`] putting a local TTY into raw mode (`cfmakeraw` + `tcsetattr`) and
//!   restoring the exact original `libc::termios` on normal exit, error, or panic unwind.
//! - Initial `TIOCGWINSZ` window dimensions + live `SIGWINCH` (`SignalKind::window_change()`)
//!   `{"type":"resize","cols":...,"rows":...}` control frames.

mod raw_term;
mod session;
#[cfg(test)]
mod tests;

pub use raw_term::{query_winsize_fd, RawTermGuard};
pub use session::run_ssh_session_headless;

use super::args::{join_exec_command, DEFAULT_CLI_ENDPOINT};
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use nix::libc;
use raw_term::{detect_local_terminal_size, spawn_stdin_poll_reader, SshInputEvent};
use session::{connect_pty_websocket, drive_ssh_ws_loop};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use stratabox_control::DEFAULT_ROOT_TOKEN;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc;

/// Arguments for `stratabox ssh <sandbox_id> [cmd...]` and `stratabox sandbox ssh <sandbox_id> [cmd...]`.
#[derive(Debug, Clone, Args)]
pub struct SshArgs {
    /// Target sandbox ID (`stratabox-<edge_id>-<code>-<uid>`).
    pub sandbox_id: String,

    /// Working directory inside the sandbox.
    #[arg(long = "cwd")]
    pub cwd: Option<String>,

    /// Execution user inside the sandbox (e.g. `root`, `nobody`, `1000:1000`).
    #[arg(short = 'u', long = "user")]
    pub user: Option<String>,

    /// Extra environment variables (`-e` / `--env KEY=VAL`).
    #[arg(short = 'e', long = "env", value_name = "KEY=VAL")]
    pub env_vars: Vec<String>,

    /// Force pseudo-terminal (`PTY`) allocation even if local stdin is not a TTY.
    #[arg(short = 't', long = "tty", default_value_t = false)]
    pub force_tty: bool,

    /// Disable pseudo-terminal (`PTY`) allocation and stream raw pipes instead.
    #[arg(short = 'T', long = "no-tty", default_value_t = false)]
    pub no_tty: bool,

    /// Initial terminal width in columns (auto-detected via `TIOCGWINSZ` when omitted).
    #[arg(long = "cols")]
    pub cols: Option<u16>,

    /// Initial terminal height in rows (auto-detected via `TIOCGWINSZ` when omitted).
    #[arg(long = "rows")]
    pub rows: Option<u16>,

    /// Control-plane or standalone Edge endpoint URL.
    #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
    pub endpoint: String,

    /// IAM bearer token.
    #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
    pub token: String,

    /// Optional command and arguments to execute instead of an interactive login shell.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub cmd: Vec<String>,
}

impl SshArgs {
    pub fn validate(&self) -> Result<()> {
        if self.sandbox_id.trim().is_empty() {
            bail!("sandbox_id must not be empty");
        }
        if self.force_tty && self.no_tty {
            bail!("invalid flag combination: --tty (-t) cannot be used with --no-tty (-T)");
        }
        if matches!(self.cols, Some(0)) {
            bail!("--cols must be greater than 0");
        }
        if matches!(self.rows, Some(0)) {
            bail!("--rows must be greater than 0");
        }
        let _ = self.parsed_env_map()?;
        Ok(())
    }

    pub(crate) fn parsed_env_map(&self) -> Result<std::collections::BTreeMap<String, String>> {
        let mut map = std::collections::BTreeMap::new();
        for item in &self.env_vars {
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

    pub fn effective_pty(&self, stdin_is_tty: bool) -> bool {
        if self.force_tty {
            true
        } else if self.no_tty {
            false
        } else if stdin_is_tty {
            true
        } else {
            // Mirror OpenSSH: interactive `stratabox ssh <id>` without a command allocates a PTY
            // unless `-T` is set, while `stratabox ssh <id> <cmd>` with non-TTY stdin uses clean pipes.
            self.cmd.is_empty()
        }
    }
}

/// Nested `stratabox sandbox <subcommand>` command group.
#[derive(Debug, Clone, Subcommand)]
pub enum SandboxSubcommand {
    /// Open an interactive full-duplex WebSocket PTY / SSH session into a sandbox.
    Ssh(SshArgs),
}

fn percent_encode_query_val(raw: &str) -> String {
    stratabox_proto::sigv4::aws_uri_encode(raw, true)
}

pub(crate) fn build_pty_query_string(args: &SshArgs, cols: u16, rows: u16, pty: bool) -> String {
    let mut params = vec![
        format!("cols={cols}"),
        format!("rows={rows}"),
        format!("pty={pty}"),
    ];
    if !args.cmd.is_empty() {
        let joined = join_exec_command(&args.cmd);
        params.push(format!("cmd={}", percent_encode_query_val(&joined)));
    }
    if let Some(cwd) = args.cwd.as_deref().filter(|s| !s.is_empty()) {
        params.push(format!("cwd={}", percent_encode_query_val(cwd)));
    }
    if let Some(user) = args.user.as_deref().filter(|s| !s.is_empty()) {
        params.push(format!("user={}", percent_encode_query_val(user)));
    }
    if let Ok(env_map) = args.parsed_env_map() {
        if let Some(b64) = stratabox_proto::models::PtyStreamQuery::encode_env_b64(&env_map) {
            params.push(format!("env_b64={}", percent_encode_query_val(&b64)));
        }
    }
    params.join("&")
}

/// Execute `stratabox ssh <sandbox_id> [cmd...]`, returning the remote command's exit code.
pub(crate) async fn run_ssh_command(args: SshArgs) -> Result<i32> {
    args.validate()?;

    let stdin_is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1;
    let use_pty = args.effective_pty(stdin_is_tty);
    let (cols, rows) = detect_local_terminal_size(args.cols, args.rows);

    let ws_conn = connect_pty_websocket(&args, cols, rows, use_pty).await?;

    // Enter raw mode only after the WebSocket handshake has succeeded so connection errors print
    // with normal cooked newline formatting, and keep `_raw_guard` alive across the entire session.
    let _raw_guard = if stdin_is_tty && use_pty {
        RawTermGuard::enter_if_tty(libc::STDIN_FILENO)
            .context("failed configuring local terminal raw mode")?
    } else {
        None
    };

    let (in_tx, in_rx) = mpsc::unbounded_channel::<SshInputEvent>();
    let stop_stdin = Arc::new(AtomicBool::new(false));
    spawn_stdin_poll_reader(Arc::clone(&stop_stdin), in_tx.clone());

    let resize_stop = Arc::clone(&stop_stdin);
    let resize_tx = in_tx.clone();
    let sigwinch_task = if let Ok(mut sigwinch) = signal(SignalKind::window_change()) {
        Some(tokio::spawn(async move {
            while sigwinch.recv().await.is_some() {
                if resize_stop.load(Ordering::Acquire) {
                    break;
                }
                if let Some((c, r)) = query_winsize_fd(libc::STDIN_FILENO)
                    .or_else(|| query_winsize_fd(libc::STDOUT_FILENO))
                {
                    if resize_tx
                        .send(SshInputEvent::Resize { cols: c, rows: r })
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }))
    } else {
        None
    };

    // When not in local TTY raw mode, trap Ctrl-C locally and forward `SIGINT` over the WebSocket.
    let sigint_task = if !(stdin_is_tty && use_pty) {
        let sig_tx = in_tx;
        Some(tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = sig_tx.send(SshInputEvent::Signal(libc::SIGINT));
            }
        }))
    } else {
        drop(in_tx);
        None
    };

    let mut stdout_sink = io::stdout();
    let exit_res = drive_ssh_ws_loop(ws_conn, in_rx, &mut stdout_sink).await;

    stop_stdin.store(true, Ordering::Release);
    if let Some(t) = sigwinch_task {
        t.abort();
    }
    if let Some(t) = sigint_task {
        t.abort();
    }

    // Explicitly drop `_raw_guard` before returning so terminal cooked mode is restored immediately.
    drop(_raw_guard);

    exit_res
}
