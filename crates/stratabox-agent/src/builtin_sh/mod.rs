//! Self-contained static POSIX shell fallback (`stratabox-agent sh -c <script>`) and `printenv0`
//! helper for minimal / `FROM scratch` OCI images that lack `/bin/sh` or dynamic libc.
//!
//! Shell state (`cwd`, `vars`, `exported`) is stored exclusively inside [`ShellEvalState`] and
//! passed explicitly to `Command::current_dir` / `Command::env` rather than mutating process-wide
//! environment or working directory, keeping subshell mutations isolated and thread-safe.

mod builtins;
mod eval;
mod exec;
mod parser;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};

const STATE_SENTINEL: &[u8] = b"__STRATABOX_STATE_END__\0";

/// Emit all current environment variables as `KEY=VALUE\0` to stdout (`stratabox-agent printenv0`).
pub fn print_env_nul() -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for (k, v) in std::env::vars_os() {
        let ks = k.to_string_lossy();
        let vs = v.to_string_lossy();
        out.write_all(ks.as_bytes())?;
        out.write_all(b"=")?;
        out.write_all(vs.as_bytes())?;
        out.write_all(b"\0")?;
    }
    out.flush()
}

/// Entrypoint when `stratabox-agent` is invoked via `argv[0] == "sh"` / `"/.stratabox/bin/sh"` or `stratabox-agent sh`.
pub fn run_sh_cli_args(args: &[String], state_fd: Option<i32>) -> i32 {
    let init_pwd = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("/"))
        .to_string_lossy()
        .into_owned();

    let mut script = None;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-c" => {
                if i + 1 < args.len() {
                    script = Some(args[i + 1].clone());
                    for rest in &args[i + 2..] {
                        positional.push(rest.clone());
                    }
                    break;
                } else {
                    let _ = writeln!(io::stderr(), "sh: -c requires an argument");
                    return 2;
                }
            }
            "-e" | "-u" | "-x" | "-s" => {
                i += 1;
            }
            arg if !arg.starts_with('-') => match fs::read_to_string(arg) {
                Ok(s) => {
                    script = Some(s);
                    for rest in &args[i + 1..] {
                        positional.push(rest.clone());
                    }
                    break;
                }
                Err(e) => {
                    let _ = writeln!(io::stderr(), "sh: {arg}: {e}");
                    return 127;
                }
            },
            _ => {
                i += 1;
            }
        }
    }

    let src = match script {
        Some(s) => s,
        None => {
            let mut buf = String::new();
            let _ = io::stdin().read_to_string(&mut buf);
            buf
        }
    };

    let mut state = ShellEvalState::from_process(positional);
    let code = state.eval_script(&src);
    state.run_exit_trap();

    if let Some(fd) = state_fd {
        write_state_fd(fd, &init_pwd, &state);
    }
    state.exit_code.unwrap_or(code)
}

fn write_state_fd(fd: i32, init_pwd: &str, state: &ShellEvalState) {
    if fd < 3 {
        return;
    }
    // SAFETY: `fd` was passed via `--state-fd` by `chronus` for post-command state emission.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let final_pwd = state.cwd.to_string_lossy();
    let _ = file.write_all(init_pwd.as_bytes());
    let _ = file.write_all(b"\0");
    let _ = file.write_all(final_pwd.as_bytes());
    let _ = file.write_all(b"\0");
    for k in &state.exported {
        if matches!(k.as_str(), "_" | "SHLVL" | "PWD" | "OLDPWD") || k.starts_with("__stratabox_") {
            continue;
        }
        if let Some(v) = state.vars.get(k) {
            let _ = file.write_all(k.as_bytes());
            let _ = file.write_all(b"=");
            let _ = file.write_all(v.as_bytes());
            let _ = file.write_all(b"\0");
        }
    }
    let _ = file.write_all(STATE_SENTINEL);
    let _ = file.flush();
}

#[derive(Clone)]
pub(crate) struct ShellEvalState {
    pub(super) cwd: PathBuf,
    pub(super) vars: BTreeMap<String, String>,
    pub(super) exported: BTreeSet<String>,
    pub(super) functions: BTreeMap<String, String>,
    pub(super) positional: Vec<String>,
    pub(super) last_status: i32,
    pub(super) exit_code: Option<i32>,
    pub(super) exit_trap: Option<String>,
}

impl ShellEvalState {
    fn from_process(positional: Vec<String>) -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let mut vars = BTreeMap::new();
        let mut exported = BTreeSet::new();
        for (k, v) in std::env::vars() {
            exported.insert(k.clone());
            vars.insert(k, v);
        }
        vars.insert("PWD".to_string(), cwd.to_string_lossy().into_owned());
        exported.insert("PWD".to_string());
        Self {
            cwd,
            vars,
            exported,
            functions: BTreeMap::new(),
            positional,
            last_status: 0,
            exit_code: None,
            exit_trap: None,
        }
    }

    fn run_exit_trap(&mut self) {
        if let Some(trap_cmd) = self.exit_trap.take() {
            let saved_exit = self.exit_code.take();
            let saved_status = self.last_status;
            let _ = self.eval_script(&trap_cmd);
            if self.exit_code.is_none() {
                self.exit_code = saved_exit;
            }
            self.last_status = saved_status;
        }
    }

    pub(super) fn set_var(&mut self, key: &str, val: &str) {
        self.vars.insert(key.to_string(), val.to_string());
    }

    pub(super) fn resolve_path(&self, raw: &str) -> PathBuf {
        let p = Path::new(raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.cwd.join(p)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_sh_stateful_script_and_redirections() {
        let tmp = tempfile::tempdir().unwrap();
        let fpath = tmp.path().join("hello.txt");
        let script = format!(
            "export GREET=static_ok && echo \"$GREET\" > '{}' && test -f '{}' && cat '{}'",
            fpath.display(),
            fpath.display(),
            fpath.display()
        );
        let mut st = ShellEvalState::from_process(Vec::new());
        let mut out = Vec::new();
        let rc = st.eval_for_capture(&script, &mut out);
        assert_eq!(rc, 0);
        assert_eq!(String::from_utf8(out).unwrap().trim(), "static_ok");
        assert_eq!(st.vars.get("GREET").map(String::as_str), Some("static_ok"));
        assert!(std::env::var("GREET").is_err());
    }

    #[test]
    fn subshell_cd_and_export_do_not_leak_to_parent_or_host_process() {
        let tmp = tempfile::tempdir().unwrap();
        let sub_dir = tmp.path().join("nested");
        fs::create_dir_all(&sub_dir).unwrap();
        let orig_proc_cwd = std::env::current_dir().unwrap();

        let mut st = ShellEvalState::from_process(Vec::new());
        let orig_shell_cwd = st.cwd.clone();
        let script = format!(
            "(cd '{}' && export SUB_ONLY=inside && pwd) && pwd && printf '|%s' \"$SUB_ONLY\"",
            sub_dir.display()
        );
        let mut out = Vec::new();
        let rc = st.eval_for_capture(&script, &mut out);
        assert_eq!(rc, 0);
        assert_eq!(st.cwd, orig_shell_cwd);
        assert_eq!(std::env::current_dir().unwrap(), orig_proc_cwd);
        assert!(!st.vars.contains_key("SUB_ONLY"));
        let text = String::from_utf8(out).unwrap();
        assert!(text.ends_with('|'));
    }
}
