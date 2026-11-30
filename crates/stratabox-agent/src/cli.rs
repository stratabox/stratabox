//! Command-line argument parser and `--env-file` loader for `stratabox-agent`.
//!
//! Uses a dependency-free parser so the statically linked musl guest binary avoids pulling in
//! external CLI derive crates.

use anyhow::Context;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use stratabox_agent::{agent_version, VSOCK_CID_ANY};

pub(crate) const HELP_TEXT: &str = "\
stratabox-agent - StrataBox in-sandbox Aether session multiplexer and Chronus execution worker

Usage: stratabox-agent <COMMAND> [OPTIONS]

Commands:
  aether     Run as the sandbox root session proxy/multiplexer
  chronus    Run as a dedicated stateful per-session chronus worker process
  sh         Self-contained static POSIX shell fallback
  printenv0  Emit all current environment variables as NUL-delimited records

Options:
  -h, --help     Print help
  -V, --version  Print version
";

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Cli {
    pub(crate) command: Commands,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Commands {
    Aether {
        unix_socket: Option<PathBuf>,
        listen_fd: Option<i32>,
        vsock_port: Option<u32>,
        vsock_cid: u32,
        tcp_addr: Option<String>,
        serial_dev: Option<PathBuf>,
        reaper: bool,
        init_user: Option<String>,
        default_cwd: Option<PathBuf>,
        env_file: Option<PathBuf>,
        in_process: bool,
    },
    Chronus {
        session_id: String,
        ipc_fd: Option<i32>,
        unix_socket: Option<PathBuf>,
        init_user: Option<String>,
        default_cwd: Option<PathBuf>,
    },
    Sh {
        state_fd: Option<i32>,
        args: Vec<String>,
    },
    Printenv0,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ParseOutcome {
    Run(Cli),
    Help(String),
    Version(String),
}

fn next_flag_val<'a>(
    flag: &str,
    inline: Option<&'a str>,
    iter: &mut impl Iterator<Item = &'a str>,
) -> Result<&'a str, String> {
    if let Some(v) = inline {
        Ok(v)
    } else {
        iter.next()
            .ok_or_else(|| format!("flag '{flag}' requires a value"))
    }
}

fn parse_num<T: std::str::FromStr>(flag: &str, raw: &str) -> Result<T, String>
where
    T::Err: std::fmt::Display,
{
    raw.parse::<T>()
        .map_err(|e| format!("invalid value '{raw}' for '{flag}': {e}"))
}

fn split_long_opt(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (arg, None),
    }
}

pub(crate) fn parse_cli_with_env<F>(raw_args: &[String], env_lookup: F) -> Result<ParseOutcome, String>
where
    F: Fn(&str) -> Option<String>,
{
    let args = if raw_args.is_empty() {
        &[][..]
    } else {
        &raw_args[1..]
    };

    let Some(first) = args.first().map(String::as_str) else {
        return Err(format!("missing subcommand\n\n{HELP_TEXT}"));
    };

    match first {
        "-h" | "--help" | "help" => Ok(ParseOutcome::Help(HELP_TEXT.to_string())),
        "-V" | "--version" => Ok(ParseOutcome::Version(format!(
            "stratabox-agent {}",
            agent_version()
        ))),
        "printenv0" => {
            if let Some(extra) = args.get(1) {
                match extra.as_str() {
                    "-h" | "--help" => return Ok(ParseOutcome::Help(HELP_TEXT.to_string())),
                    other => return Err(format!("unexpected argument '{other}' for 'printenv0'")),
                }
            }
            Ok(ParseOutcome::Run(Cli {
                command: Commands::Printenv0,
            }))
        }
        "sh" => {
            let mut state_fd: Option<i32> = None;
            let mut trailing: Vec<String> = Vec::new();
            let mut idx = 1usize;
            while idx < args.len() {
                let cur = args[idx].as_str();
                if cur == "--state-fd" {
                    let val = args
                        .get(idx + 1)
                        .ok_or_else(|| "flag '--state-fd' requires a value".to_string())?;
                    state_fd = Some(parse_num("--state-fd", val)?);
                    idx += 2;
                } else if let Some(val) = cur.strip_prefix("--state-fd=") {
                    state_fd = Some(parse_num("--state-fd", val)?);
                    idx += 1;
                } else {
                    trailing.extend(args[idx..].iter().cloned());
                    break;
                }
            }
            Ok(ParseOutcome::Run(Cli {
                command: Commands::Sh {
                    state_fd,
                    args: trailing,
                },
            }))
        }
        "aether" => {
            let mut unix_socket: Option<PathBuf> = None;
            let mut listen_fd: Option<i32> = None;
            let mut vsock_port: Option<u32> = None;
            let mut vsock_cid: u32 = VSOCK_CID_ANY;
            let mut tcp_addr: Option<String> = None;
            let mut serial_dev: Option<PathBuf> = None;
            let mut reaper = false;
            let mut init_user: Option<String> = None;
            let mut default_cwd: Option<PathBuf> = None;
            let mut env_file: Option<PathBuf> = None;
            let mut in_process = false;

            let mut it = args[1..].iter().map(String::as_str);
            while let Some(raw) = it.next() {
                if raw == "-h" || raw == "--help" {
                    return Ok(ParseOutcome::Help(HELP_TEXT.to_string()));
                }
                let (flag, inline) = split_long_opt(raw);
                match flag {
                    "--unix-socket" | "--listen-unix" => {
                        unix_socket = Some(PathBuf::from(next_flag_val(flag, inline, &mut it)?));
                    }
                    "--listen-fd" => {
                        let v = next_flag_val(flag, inline, &mut it)?;
                        listen_fd = Some(parse_num(flag, v)?);
                    }
                    "--vsock-port" | "--listen-vsock-port" => {
                        let v = next_flag_val(flag, inline, &mut it)?;
                        vsock_port = Some(parse_num(flag, v)?);
                    }
                    "--vsock-cid" => {
                        let v = next_flag_val(flag, inline, &mut it)?;
                        vsock_cid = parse_num(flag, v)?;
                    }
                    "--tcp-addr" | "--listen-tcp" => {
                        tcp_addr = Some(next_flag_val(flag, inline, &mut it)?.to_string());
                    }
                    "--serial-dev" => {
                        serial_dev = Some(PathBuf::from(next_flag_val(flag, inline, &mut it)?));
                    }
                    "--reaper" => {
                        if let Some(v) = inline {
                            reaper = parse_num(flag, v)?;
                        } else {
                            reaper = true;
                        }
                    }
                    "--init-user" => {
                        init_user = Some(next_flag_val(flag, inline, &mut it)?.to_string());
                    }
                    "--default-cwd" => {
                        default_cwd = Some(PathBuf::from(next_flag_val(flag, inline, &mut it)?));
                    }
                    "--env-file" => {
                        env_file = Some(PathBuf::from(next_flag_val(flag, inline, &mut it)?));
                    }
                    "--in-process" => {
                        if let Some(v) = inline {
                            in_process = parse_num(flag, v)?;
                        } else {
                            in_process = true;
                        }
                    }
                    other => return Err(format!("unknown option '{other}' for 'aether'")),
                }
            }

            if init_user.is_none() {
                init_user = env_lookup("STRATABOX_INIT_USER").filter(|s| !s.is_empty());
            }
            if default_cwd.is_none() {
                default_cwd = env_lookup("STRATABOX_OCI_WORKDIR")
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from);
            }

            Ok(ParseOutcome::Run(Cli {
                command: Commands::Aether {
                    unix_socket,
                    listen_fd,
                    vsock_port,
                    vsock_cid,
                    tcp_addr,
                    serial_dev,
                    reaper,
                    init_user,
                    default_cwd,
                    env_file,
                    in_process,
                },
            }))
        }
        "chronus" => {
            let mut session_id = "default".to_string();
            let mut ipc_fd: Option<i32> = None;
            let mut unix_socket: Option<PathBuf> = None;
            let mut init_user: Option<String> = None;
            let mut default_cwd: Option<PathBuf> = None;

            let mut it = args[1..].iter().map(String::as_str);
            while let Some(raw) = it.next() {
                if raw == "-h" || raw == "--help" {
                    return Ok(ParseOutcome::Help(HELP_TEXT.to_string()));
                }
                let (flag, inline) = split_long_opt(raw);
                match flag {
                    "--session-id" => {
                        session_id = next_flag_val(flag, inline, &mut it)?.to_string();
                    }
                    "--ipc-fd" => {
                        let v = next_flag_val(flag, inline, &mut it)?;
                        ipc_fd = Some(parse_num(flag, v)?);
                    }
                    "--unix-socket" => {
                        unix_socket = Some(PathBuf::from(next_flag_val(flag, inline, &mut it)?));
                    }
                    "--init-user" => {
                        init_user = Some(next_flag_val(flag, inline, &mut it)?.to_string());
                    }
                    "--default-cwd" => {
                        default_cwd = Some(PathBuf::from(next_flag_val(flag, inline, &mut it)?));
                    }
                    other => return Err(format!("unknown option '{other}' for 'chronus'")),
                }
            }

            if init_user.is_none() {
                init_user = env_lookup("STRATABOX_INIT_USER").filter(|s| !s.is_empty());
            }
            if default_cwd.is_none() {
                default_cwd = env_lookup("STRATABOX_OCI_WORKDIR")
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from);
            }

            Ok(ParseOutcome::Run(Cli {
                command: Commands::Chronus {
                    session_id,
                    ipc_fd,
                    unix_socket,
                    init_user,
                    default_cwd,
                },
            }))
        }
        other => Err(format!("unrecognized subcommand '{other}'\n\n{HELP_TEXT}")),
    }
}

/// Parse a UTF-8 JSON `BTreeMap<String, String>` env file (if present and non-empty) and apply each
/// valid `(k, v)` pair via `std::env::set_var` on the main thread before Tokio starts worker threads.
pub(crate) fn load_and_apply_env_file(path: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    let raw = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e.into()),
    };
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let parsed: BTreeMap<String, String> = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON env map in '{}'", path.display()))?;
    for (k, v) in &parsed {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            continue;
        }
        std::env::set_var(k, v);
    }
    Ok(parsed)
}

/// Populate `aether`'s `default_cwd` (`STRATABOX_OCI_WORKDIR`) and `init_user` (`STRATABOX_INIT_USER`)
/// from an already-loaded `--env-file` map without overriding explicit CLI flags.
pub(crate) fn resolve_aether_args_from_env_map(
    loaded: &BTreeMap<String, String>,
    default_cwd: &mut Option<PathBuf>,
    init_user: &mut Option<String>,
) {
    if default_cwd.is_none() {
        if let Some(wd) = loaded
            .get("STRATABOX_OCI_WORKDIR")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            *default_cwd = Some(PathBuf::from(wd));
        }
    }
    if init_user.is_none() {
        if let Some(u) = loaded
            .get("STRATABOX_INIT_USER")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            *init_user = Some(u.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn cli_parser_covers_all_subcommands_aliases_inline_equals_and_env_fallbacks() {
        assert!(matches!(
            parse_cli_with_env(&vec_s(&["stratabox-agent", "--help"]), |_| None).unwrap(),
            ParseOutcome::Help(_)
        ));
        assert!(matches!(
            parse_cli_with_env(&vec_s(&["stratabox-agent", "-V"]), |_| None).unwrap(),
            ParseOutcome::Version(_)
        ));

        let parsed = parse_cli_with_env(
            &vec_s(&[
                "stratabox-agent",
                "aether",
                "--listen-unix=/run/aether.sock",
                "--listen-fd",
                "17",
                "--listen-vsock-port=9500",
                "--vsock-cid",
                "3",
                "--listen-tcp",
                "127.0.0.1:8080",
                "--serial-dev=/dev/vport0p1",
                "--reaper",
                "--in-process",
                "--env-file",
                "/.stratabox/env",
            ]),
            |k| match k {
                "STRATABOX_INIT_USER" => Some("nobody".into()),
                "STRATABOX_OCI_WORKDIR" => Some("/workspace".into()),
                _ => None,
            },
        )
        .unwrap();

        assert_eq!(
            parsed,
            ParseOutcome::Run(Cli {
                command: Commands::Aether {
                    unix_socket: Some(PathBuf::from("/run/aether.sock")),
                    listen_fd: Some(17),
                    vsock_port: Some(9500),
                    vsock_cid: 3,
                    tcp_addr: Some("127.0.0.1:8080".into()),
                    serial_dev: Some(PathBuf::from("/dev/vport0p1")),
                    reaper: true,
                    init_user: Some("nobody".into()),
                    default_cwd: Some(PathBuf::from("/workspace")),
                    env_file: Some(PathBuf::from("/.stratabox/env")),
                    in_process: true,
                }
            })
        );

        let chronus = parse_cli_with_env(
            &vec_s(&[
                "stratabox-agent",
                "chronus",
                "--session-id=sess-1",
                "--ipc-fd",
                "32",
                "--init-user",
                "1000:1000",
                "--default-cwd=/custom",
            ]),
            |k| match k {
                "STRATABOX_INIT_USER" => Some("nobody".into()),
                "STRATABOX_OCI_WORKDIR" => Some("/ignored".into()),
                _ => None,
            },
        )
        .unwrap();
        assert_eq!(
            chronus,
            ParseOutcome::Run(Cli {
                command: Commands::Chronus {
                    session_id: "sess-1".into(),
                    ipc_fd: Some(32),
                    unix_socket: None,
                    init_user: Some("1000:1000".into()),
                    default_cwd: Some(PathBuf::from("/custom")),
                }
            })
        );

        let sh = parse_cli_with_env(
            &vec_s(&[
                "stratabox-agent",
                "sh",
                "--state-fd",
                "33",
                "-c",
                "echo --unknown-flag",
                "--arg0",
            ]),
            |_| None,
        )
        .unwrap();
        assert_eq!(
            sh,
            ParseOutcome::Run(Cli {
                command: Commands::Sh {
                    state_fd: Some(33),
                    args: vec_s(&["-c", "echo --unknown-flag", "--arg0"]),
                }
            })
        );

        assert_eq!(
            parse_cli_with_env(&vec_s(&["stratabox-agent", "printenv0"]), |_| None).unwrap(),
            ParseOutcome::Run(Cli {
                command: Commands::Printenv0
            })
        );
        assert!(parse_cli_with_env(&vec_s(&["stratabox-agent"]), |_| None).is_err());
        assert!(
            parse_cli_with_env(&vec_s(&["stratabox-agent", "aether", "--bogus"]), |_| None)
                .is_err()
        );
    }

    #[test]
    fn env_file_handles_missing_empty_valid_and_invalid_json() {
        let dir = tempfile::tempdir().unwrap();

        let missing = dir.path().join("does-not-exist.json");
        assert!(load_and_apply_env_file(&missing).unwrap().is_empty());

        let empty = dir.path().join("empty.json");
        std::fs::write(&empty, "   \n  ").unwrap();
        assert!(load_and_apply_env_file(&empty).unwrap().is_empty());

        let bad = dir.path().join("bad.json");
        std::fs::write(&bad, "{not-json").unwrap();
        assert!(load_and_apply_env_file(&bad).is_err());

        let valid = dir.path().join("env.json");
        std::fs::write(
            &valid,
            r#"{"STRATABOX_TEST_ENV_FILE_KEY":"hello_world","STRATABOX_OCI_WORKDIR":"/app/work","STRATABOX_INIT_USER":"tester"}"#,
        )
        .unwrap();
        let loaded = load_and_apply_env_file(&valid).unwrap();
        assert_eq!(
            std::env::var("STRATABOX_TEST_ENV_FILE_KEY").as_deref(),
            Ok("hello_world")
        );

        let mut cwd: Option<PathBuf> = None;
        let mut user: Option<String> = None;
        resolve_aether_args_from_env_map(&loaded, &mut cwd, &mut user);
        assert_eq!(cwd, Some(PathBuf::from("/app/work")));
        assert_eq!(user.as_deref(), Some("tester"));

        let mut explicit_cwd = Some(PathBuf::from("/explicit"));
        let mut explicit_user = Some("explicit_user".to_string());
        resolve_aether_args_from_env_map(&loaded, &mut explicit_cwd, &mut explicit_user);
        assert_eq!(explicit_cwd, Some(PathBuf::from("/explicit")));
        assert_eq!(explicit_user.as_deref(), Some("explicit_user"));
    }
}
