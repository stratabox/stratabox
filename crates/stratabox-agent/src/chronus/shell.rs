//! Shell binary discovery, stateful trap wrapper generation, UID/GID resolution, and `pre_exec` setup.

use super::passwd::{lookup_user_by_name, lookup_user_by_uid, SYSTEM_PASSWD_PATH};
use crate::elf_check::is_executable_runnable_in_current_rootfs;
use crate::reaper::mark_high_fds_cloexec_except;
use parking_lot::Mutex;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use stratabox_proto::{ApiError, ApiResult};
use tokio::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedUser {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) home: Option<PathBuf>,
    pub(crate) username: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum ExecutionShell {
    Direct {
        program: &'static str,
        is_bash: bool,
    },
    Busybox {
        program: &'static str,
    },
    AgentBuiltin {
        agent_bin: PathBuf,
    },
}

impl ExecutionShell {
    pub(crate) fn display_label(&self) -> String {
        match self {
            Self::Direct { program, .. } => (*program).to_string(),
            Self::Busybox { program } => format!("{program} sh"),
            Self::AgentBuiltin { agent_bin } => format!("{} sh", agent_bin.display()),
        }
    }

    pub(crate) fn build_interactive_command(&self) -> Command {
        match self {
            Self::Direct { program, .. } => Command::new(program),
            Self::Busybox { program } => {
                let mut cmd = Command::new(program);
                cmd.arg("sh");
                cmd
            }
            Self::AgentBuiltin { agent_bin } => {
                let mut cmd = Command::new(agent_bin);
                cmd.arg("sh");
                cmd
            }
        }
    }

    pub(crate) fn build_plain_command(&self, script: &str) -> Command {
        match self {
            Self::Direct { program, .. } => {
                let mut cmd = Command::new(program);
                cmd.arg("-c").arg(script);
                cmd
            }
            Self::Busybox { program } => {
                let mut cmd = Command::new(program);
                cmd.arg("sh").arg("-c").arg(script);
                cmd
            }
            Self::AgentBuiltin { agent_bin } => {
                let mut cmd = Command::new(agent_bin);
                cmd.arg("sh").arg("-c").arg(script);
                cmd
            }
        }
    }

    pub(super) fn build_stateful_command(&self, user_cmd: &str, state_fd: i32) -> Command {
        match self {
            Self::Direct { program, is_bash } => {
                let wrapped = build_stateful_script(user_cmd, state_fd, *is_bash);
                let mut cmd = Command::new(program);
                cmd.arg("-c").arg(wrapped);
                cmd
            }
            Self::Busybox { program } => {
                let wrapped = build_stateful_script(user_cmd, state_fd, false);
                let mut cmd = Command::new(program);
                cmd.arg("sh").arg("-c").arg(wrapped);
                cmd
            }
            Self::AgentBuiltin { agent_bin } => {
                let mut cmd = Command::new(agent_bin);
                cmd.arg("sh")
                    .arg("--state-fd")
                    .arg(state_fd.to_string())
                    .arg("-c")
                    .arg(user_cmd);
                cmd
            }
        }
    }

    fn is_still_runnable(&self) -> bool {
        match self {
            Self::Direct { program, .. } | Self::Busybox { program } => {
                is_executable_runnable_in_current_rootfs(Path::new(program))
            }
            Self::AgentBuiltin { agent_bin } => agent_bin.is_file(),
        }
    }
}

fn probe_shell_exec(path: &str, args: &[&str]) -> bool {
    if !is_executable_runnable_in_current_rootfs(Path::new(path)) {
        return false;
    }
    std::process::Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|st| st.success())
        .unwrap_or(false)
}

pub(crate) fn resolve_execution_shell() -> ExecutionShell {
    // Protected `/.stratabox/bin/*` mounts are read-only (`ro,nosuid,nodev`) for the sandbox
    // lifetime, so dynamic-linker compatibility only needs to be probed once per worker process.
    static STRATABOX_BASH_OK: OnceLock<bool> = OnceLock::new();
    static STRATABOX_SH_OK: OnceLock<bool> = OnceLock::new();
    static STRATABOX_BUSYBOX_OK: OnceLock<bool> = OnceLock::new();
    static FALLBACK_SHELL_CACHE: Mutex<Option<ExecutionShell>> = Mutex::new(None);

    if *STRATABOX_BASH_OK.get_or_init(|| probe_shell_exec("/.stratabox/bin/bash", &["-c", ":"])) {
        return ExecutionShell::Direct {
            program: "/.stratabox/bin/bash",
            is_bash: true,
        };
    }
    if *STRATABOX_SH_OK.get_or_init(|| probe_shell_exec("/.stratabox/bin/sh", &["-c", ":"])) {
        return ExecutionShell::Direct {
            program: "/.stratabox/bin/sh",
            is_bash: false,
        };
    }
    if *STRATABOX_BUSYBOX_OK
        .get_or_init(|| probe_shell_exec("/.stratabox/bin/busybox", &["sh", "-c", ":"]))
    {
        return ExecutionShell::Busybox {
            program: "/.stratabox/bin/busybox",
        };
    }

    // Re-probe mutable OCI rootfs shells only if the cached path was unlinked or replaced.
    if let Some(cached) = FALLBACK_SHELL_CACHE.lock().clone() {
        if cached.is_still_runnable() {
            return cached;
        }
    }

    let resolved = 'probe: {
        for &bash_cand in &["/bin/bash", "/usr/bin/bash"] {
            if probe_shell_exec(bash_cand, &["-c", ":"]) {
                break 'probe ExecutionShell::Direct {
                    program: bash_cand,
                    is_bash: true,
                };
            }
        }
        for &sh_cand in &["/bin/sh", "/usr/bin/sh", "/bin/ash"] {
            if probe_shell_exec(sh_cand, &["-c", ":"]) {
                break 'probe ExecutionShell::Direct {
                    program: sh_cand,
                    is_bash: false,
                };
            }
        }
        for &bb_cand in &["/bin/busybox", "/usr/bin/busybox"] {
            if probe_shell_exec(bb_cand, &["sh", "-c", ":"]) {
                break 'probe ExecutionShell::Busybox { program: bb_cand };
            }
        }

        // Fallback for `FROM scratch` rootfses lacking `/bin/sh` or dynamic libc: execute the
        // static POSIX shell built into `stratabox-agent`.
        let agent_bin = if Path::new("/.stratabox/bin/stratabox-agent").is_file() {
            PathBuf::from("/.stratabox/bin/stratabox-agent")
        } else {
            std::env::current_exe()
                .unwrap_or_else(|_| PathBuf::from("/.stratabox/bin/stratabox-agent"))
        };
        ExecutionShell::AgentBuiltin { agent_bin }
    };

    *FALLBACK_SHELL_CACHE.lock() = Some(resolved.clone());
    resolved
}

/// Select the runnable shell binary inside the sandbox.
///
/// Prefers read-only platform shells (`/.stratabox/bin/bash`, `/.stratabox/bin/sh`) when runnable
/// so untrusted modifications to `/bin/bash` do not affect `chronus`, falling back to the guest
/// rootfs shell or `/.stratabox/bin/stratabox-agent` (`stratabox-agent sh`) on minimal images.
pub fn select_shell() -> (&'static str, bool) {
    match resolve_execution_shell() {
        ExecutionShell::Direct { program, is_bash } => (program, is_bash),
        ExecutionShell::Busybox { program } => (program, false),
        ExecutionShell::AgentBuiltin { .. } => ("/.stratabox/bin/stratabox-agent", false),
    }
}

fn build_stateful_script(user_cmd: &str, state_fd: i32, is_bash: bool) -> String {
    if is_bash {
        // Use bash builtins (`compgen -e`, `printf`, `${!k}`, `$PWD`) so the EXIT trap works
        // without spawning external processes even if user code empties `PATH`.
        format!(
            "__stratabox_init_pwd=\"$PWD\"\n\
             __stratabox_capture() {{\n\
               local __stratabox_ec=$?\n\
               set +e +u +f 2>/dev/null || true\n\
               local IFS=$' \\t\\n'\n\
               {{\n\
                 printf '%s\\0%s\\0' \"$__stratabox_init_pwd\" \"$PWD\"\n\
                 for __stratabox_k in $(compgen -e); do\n\
                   case \"$__stratabox_k\" in\n\
                     _|SHLVL|PWD|OLDPWD|__stratabox_*) ;;\n\
                     *) printf '%s=%s\\0' \"$__stratabox_k\" \"${{!__stratabox_k}}\" ;;\n\
                   esac\n\
                 done\n\
                 printf '__STRATABOX_STATE_END__\\0'\n\
               }} >&{state_fd} 2>/dev/null || true\n\
               exec {state_fd}>&- 2>/dev/null || true\n\
               exit \"$__stratabox_ec\"\n\
             }}\n\
             trap __stratabox_capture EXIT\n\
             {user_cmd}"
        )
    } else {
        format!(
            "__stratabox_init_pwd=\"$PWD\"\n\
             __stratabox_capture() {{\n\
               __stratabox_ec=$?\n\
               set +e +u +f 2>/dev/null || true\n\
               {{\n\
                 printf '%s\\0%s\\0' \"$__stratabox_init_pwd\" \"$PWD\"\n\
                 /.stratabox/bin/stratabox-agent printenv0 2>/dev/null || /usr/bin/env -0 2>/dev/null || env -0 2>/dev/null || /bin/busybox env -0 2>/dev/null || true\n\
                 printf '__STRATABOX_STATE_END__\\0'\n\
               }} >&{state_fd} 2>/dev/null || true\n\
               exec {state_fd}>&- 2>/dev/null || true\n\
               exit \"$__stratabox_ec\"\n\
             }}\n\
             trap __stratabox_capture EXIT\n\
             {user_cmd}"
        )
    }
}

/// Async-signal-safe `pre_exec` setup:
/// 1. Isolate child in its own process group (`setpgid(0, 0)`).
/// 2. Enforce `FD_CLOEXEC` across all descriptors `>= 3` except optional `state_fd` so internal
///    RPC sockets never leak into user processes.
/// 3. Switch GID/UID when requested.
/// 4. Restore `PR_SET_DUMPABLE = 1` for the child so user commands keep normal `/proc/self/fd/*`
///    visibility while `aether` and `chronus` remain non-dumpable.
pub(crate) unsafe fn pre_exec_setup(
    state_fd: Option<i32>,
    user: Option<&ResolvedUser>,
) -> io::Result<()> {
    if libc::setpgid(0, 0) < 0 {
        return Err(io::Error::last_os_error());
    }
    mark_high_fds_cloexec_except(state_fd)?;

    if let Some(u) = user {
        let cur_euid = libc::geteuid();
        let cur_egid = libc::getegid();
        if u.uid != cur_euid || u.gid != cur_egid {
            let _ = libc::setgroups(0, std::ptr::null());
            if libc::setgid(u.gid) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(u.uid) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    let _ = libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
    Ok(())
}

pub(crate) fn resolve_user(spec: Option<&str>) -> ApiResult<Option<ResolvedUser>> {
    resolve_user_from_passwd(spec, Path::new(SYSTEM_PASSWD_PATH))
}

pub(super) fn resolve_user_from_passwd(
    spec: Option<&str>,
    passwd_path: &Path,
) -> ApiResult<Option<ResolvedUser>> {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };

    if let Some((u_str, g_str)) = raw.split_once(':') {
        let uid: u32 = u_str.parse().map_err(|_| {
            ApiError::invalid_argument(format!("invalid numeric uid in user spec '{raw}'"))
        })?;
        let gid: u32 = g_str.parse().map_err(|_| {
            ApiError::invalid_argument(format!("invalid numeric gid in user spec '{raw}'"))
        })?;
        let (home, username) = match lookup_user_by_uid(passwd_path, uid) {
            Ok(Some(entry)) => (entry.home, entry.username),
            _ => (None, None),
        };
        return Ok(Some(ResolvedUser {
            uid,
            gid,
            home,
            username,
        }));
    }

    if let Ok(uid) = raw.parse::<u32>() {
        if let Ok(Some(resolved)) = lookup_user_by_uid(passwd_path, uid) {
            return Ok(Some(resolved));
        }
        return Ok(Some(ResolvedUser {
            uid,
            gid: uid,
            home: None,
            username: None,
        }));
    }

    match lookup_user_by_name(passwd_path, raw) {
        Ok(Some(resolved)) => Ok(Some(resolved)),
        Ok(None) => builtin_fallback_user(raw),
        Err(e) if e.kind() == io::ErrorKind::NotFound => builtin_fallback_user(raw),
        Err(e) => Err(ApiError::internal(format!(
            "failed reading /etc/passwd while resolving user '{raw}': {e}"
        ))),
    }
}

fn builtin_fallback_user(raw: &str) -> ApiResult<Option<ResolvedUser>> {
    match raw {
        "root" => Ok(Some(ResolvedUser {
            uid: 0,
            gid: 0,
            home: Some(PathBuf::from("/root")),
            username: Some("root".to_string()),
        })),
        "nobody" => Ok(Some(ResolvedUser {
            uid: 65534,
            gid: 65534,
            home: Some(PathBuf::from("/nonexistent")),
            username: Some("nobody".to_string()),
        })),
        _ => Err(ApiError::invalid_argument(format!("unknown user '{raw}'"))),
    }
}
