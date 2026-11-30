//! Short ergonomic StrataBox CLI entrypoint (`stratabox`).
//!
//! Shares the exact unified CLI engine with `stratabox-daemon` (`ops_cli::run_binary_entrypoint`),
//! presenting `stratabox` as the primary command name in `--help` and diagnostics.

use std::process::ExitCode;

fn main() -> ExitCode {
    stratabox_daemon::run_binary_entrypoint("stratabox")
}
