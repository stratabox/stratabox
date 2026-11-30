//! `stratabox-daemon` CLI entrypoint (`cluster`, `control`, `edge`, `doctor`, `fleet`, `layer`, `ps`, `exec`, `rm`, `bench`).
//!
//! Shares the exact unified CLI engine with the short `stratabox` binary (`ops_cli::run_binary_entrypoint`).

use std::process::ExitCode;

fn main() -> ExitCode {
    stratabox_daemon::run_binary_entrypoint("stratabox-daemon")
}
