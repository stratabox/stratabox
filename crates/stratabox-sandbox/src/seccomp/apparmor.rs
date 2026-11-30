//! AppArmor profile rendering, `apparmor_parser` lifecycle management, and async-signal-safe
//! post-mount `/proc/self/attr/apparmor/exec` child profile transition.

use parking_lot::Mutex;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Canonical AppArmor profile name confining StrataBox `Container` and `FnCall` sandboxes.
pub const STRATABOX_APPARMOR_PROFILE_NAME: &str = "stratabox-sandbox";

struct AppArmorRegistryState {
    refcount: usize,
    loaded_by_us: bool,
    active: bool,
}

static APPARMOR_STATE: Mutex<AppArmorRegistryState> = Mutex::new(AppArmorRegistryState {
    refcount: 0,
    loaded_by_us: false,
    active: false,
});

/// Dedicated loader lock serializing `apparmor_parser` subprocess invocations without holding
/// `APPARMOR_STATE` across blocking child I/O (strict lock order: `APPARMOR_IO_LOCK -> APPARMOR_STATE`).
static APPARMOR_IO_LOCK: Mutex<()> = Mutex::new(());

/// Locate `apparmor_parser` if installed on the host.
pub fn locate_apparmor_parser() -> Option<PathBuf> {
    for cand in [
        "/usr/sbin/apparmor_parser",
        "/sbin/apparmor_parser",
        "/usr/bin/apparmor_parser",
    ] {
        let p = Path::new(cand);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let p = dir.join("apparmor_parser");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Check whether AppArmor LSM securityfs is active on this host.
pub fn apparmor_is_available() -> bool {
    Path::new("/sys/kernel/security/apparmor/profiles").exists()
        && Path::new("/proc/self/attr/apparmor/exec").exists()
        && locate_apparmor_parser().is_some()
}

/// Check whether `profile_name` is currently loaded in `/sys/kernel/security/apparmor/profiles`.
pub fn is_apparmor_profile_loaded(profile_name: &str) -> bool {
    let Ok(text) = fs::read_to_string("/sys/kernel/security/apparmor/profiles") else {
        return false;
    };
    text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == profile_name
            || trimmed
                .strip_prefix(profile_name)
                .is_some_and(|rest| rest.starts_with(' '))
    })
}

/// Render the StrataBox AppArmor confinement profile.
pub fn render_stratabox_apparmor_profile(
    profile_name: &str,
    deny_kpagecgroup_open: bool,
) -> String {
    let abi = if Path::new("/etc/apparmor.d/abi/5.0").exists() {
        "abi <abi/5.0>,"
    } else if Path::new("/etc/apparmor.d/abi/4.0").exists() {
        "abi <abi/4.0>,"
    } else {
        "abi <abi/3.0>,"
    };

    let extra_proc_read_denies = if deny_kpagecgroup_open {
        "  deny /proc/kpagecgroup rwlkm,\n  deny /proc/kcore rwlkm,\n  deny /proc/kallsyms rwlkm,\n"
    } else {
        "  deny /proc/kpagecgroup wlkm,\n  deny /proc/kcore wlkm,\n  deny /proc/kallsyms wlkm,\n"
    };

    format!(
        "{abi}\n\
         include <tunables/global>\n\
         \n\
         profile {profile_name} flags=(attach_disconnected,mediate_deleted) {{\n\
           allow capability,\n\
           allow file rwlkm /{{**,}},\n\
           allow ix /**,\n\
           allow network,\n\
           allow unix,\n\
           allow signal,\n\
           allow ptrace,\n\
           allow mqueue,\n\
           allow io_uring,\n\
         \n\
           deny userns,\n\
           deny mount,\n\
           deny umount,\n\
           deny pivot_root,\n\
         \n\
           deny capability sys_admin,\n\
           deny capability sys_module,\n\
           deny capability sys_rawio,\n\
           deny capability sys_boot,\n\
           deny capability sys_time,\n\
           deny capability mknod,\n\
           deny capability mac_admin,\n\
           deny capability mac_override,\n\
           deny capability bpf,\n\
           deny capability perfmon,\n\
           deny capability syslog,\n\
           deny capability audit_control,\n\
           deny capability audit_read,\n\
           deny capability net_admin,\n\
         \n\
         {extra_proc_read_denies}\
           deny /proc/kpageflags rwlkm,\n\
           deny /proc/kpagecount rwlkm,\n\
           deny /proc/keys rwlkm,\n\
           deny /proc/key-users rwlkm,\n\
           deny /proc/kmsg rwlkm,\n\
           deny /proc/sysrq-trigger wlkm,\n\
           deny /proc/*/pagemap rwlkm,\n\
           deny /proc/*/task/*/pagemap rwlkm,\n\
           deny /proc/*/mem rwlkm,\n\
           deny /proc/*/task/*/mem rwlkm,\n\
           deny /proc/*/clear_refs wlkm,\n\
           deny /proc/sys/** wlkm,\n\
           deny /sys/** wlkm,\n\
           deny /sys/firmware/** rwlkm,\n\
           deny /sys/kernel/security/** rwlkm,\n\
           deny /sys/kernel/debug/** rwlkm,\n\
           deny /sys/kernel/tracing/** rwlkm,\n\
           deny /sys/fs/bpf/** rwlkm,\n\
           deny /.stratabox/** wlkm,\n\
           deny /etc/shadow rwlkm,\n\
           deny /etc/gshadow rwlkm,\n\
           deny /var/log/stratabox/** rwlkm,\n\
           deny /run/stratabox/** rwlkm,\n\
           deny /**/aether.sock rwlkm,\n\
           deny /**/aether.log rwlkm,\n\
           deny /**/chronus.sock rwlkm,\n\
           deny /**/chronus.log rwlkm,\n\
         }}\n"
    )
}

/// Load an AppArmor profile into the kernel via `apparmor_parser -r -K` (from stdin,
/// writing zero files to `/etc/apparmor.d` or `/var/cache/apparmor`).
pub fn load_apparmor_profile_text(profile_text: &str) -> io::Result<()> {
    let parser = locate_apparmor_parser()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "apparmor_parser not installed"))?;
    let mut child = Command::new(parser)
        .args(["-r", "-K"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(profile_text.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "apparmor_parser -r -K failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Unload an AppArmor profile from the kernel via `apparmor_parser -R`.
pub fn unload_apparmor_profile_text(profile_text: &str) -> io::Result<()> {
    let Some(parser) = locate_apparmor_parser() else {
        return Ok(());
    };
    let mut child = Command::new(parser)
        .arg("-R")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(profile_text.as_bytes());
    }
    let _ = child.wait();
    Ok(())
}

/// RAII reference-counted lease on the kernel `stratabox-sandbox` AppArmor profile.
#[derive(Debug)]
pub struct AppArmorProfileLease {
    active: bool,
}

impl AppArmorProfileLease {
    pub fn acquire() -> Self {
        // Fast path when profile state is already initialized.
        {
            let mut guard = APPARMOR_STATE.lock();
            if guard.refcount > 0 {
                guard.refcount += 1;
                return Self {
                    active: guard.active,
                };
            }
        }

        let _io_guard = APPARMOR_IO_LOCK.lock();
        {
            let mut guard = APPARMOR_STATE.lock();
            if guard.refcount > 0 {
                guard.refcount += 1;
                return Self {
                    active: guard.active,
                };
            }
        }

        if !apparmor_is_available() {
            let mut guard = APPARMOR_STATE.lock();
            guard.refcount = 1;
            guard.loaded_by_us = false;
            guard.active = false;
            return Self { active: false };
        }

        let already_loaded = is_apparmor_profile_loaded(STRATABOX_APPARMOR_PROFILE_NAME);
        let profile_text =
            render_stratabox_apparmor_profile(STRATABOX_APPARMOR_PROFILE_NAME, false);
        let load_ok = load_apparmor_profile_text(&profile_text).is_ok();

        let mut guard = APPARMOR_STATE.lock();
        if load_ok {
            guard.refcount = 1;
            guard.loaded_by_us = !already_loaded;
            guard.active = true;
            Self { active: true }
        } else {
            guard.refcount = 1;
            guard.loaded_by_us = false;
            guard.active = already_loaded;
            Self {
                active: already_loaded,
            }
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn active_refcount() -> usize {
        APPARMOR_STATE.lock().refcount
    }

    pub fn exec_transition_bytes(&self) -> Option<Vec<u8>> {
        if self.active {
            Some(format!("exec {STRATABOX_APPARMOR_PROFILE_NAME}").into_bytes())
        } else {
            None
        }
    }
}

impl Clone for AppArmorProfileLease {
    fn clone(&self) -> Self {
        let mut guard = APPARMOR_STATE.lock();
        guard.refcount += 1;
        Self {
            active: self.active,
        }
    }
}

impl Drop for AppArmorProfileLease {
    fn drop(&mut self) {
        // Fast path when other leases remain active.
        {
            let mut guard = APPARMOR_STATE.lock();
            if guard.refcount > 1 {
                guard.refcount -= 1;
                return;
            }
        }

        let _io_guard = APPARMOR_IO_LOCK.lock();
        let should_unload = {
            let mut guard = APPARMOR_STATE.lock();
            if guard.refcount == 0 {
                return;
            }
            guard.refcount -= 1;
            if guard.refcount == 0 && guard.loaded_by_us {
                guard.loaded_by_us = false;
                guard.active = false;
                true
            } else {
                false
            }
        };

        if should_unload {
            let profile_text =
                render_stratabox_apparmor_profile(STRATABOX_APPARMOR_PROFILE_NAME, false);
            let _ = unload_apparmor_profile_text(&profile_text);
        }
    }
}

/// Async-signal-safe helper writing `"exec <profile>"` to `/proc/self/attr/apparmor/exec`
/// right before `execve` — after all `CLONE_NEW*` namespaces and mounts are established
/// so `kernel.apparmor_restrict_unprivileged_userns = 1` is never triggered during setup.
///
/// Returns `0` on success or positive `errno` on failure.
///
/// # Safety
/// Must be called in the child process immediately prior to `execve`.
pub(crate) unsafe fn prepare_apparmor_exec_transition_raw(exec_cmd: &[u8]) -> i32 {
    if exec_cmd.is_empty() {
        return 0;
    }
    let mut fd = libc::open(
        c"/proc/self/attr/apparmor/exec".as_ptr(),
        libc::O_WRONLY | libc::O_CLOEXEC,
    );
    if fd < 0 {
        fd = libc::open(
            c"/proc/self/attr/exec".as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC,
        );
    }
    if fd < 0 {
        return *libc::__errno_location();
    }
    let n = libc::write(fd, exec_cmd.as_ptr().cast::<libc::c_void>(), exec_cmd.len());
    let err = if n < 0 { *libc::__errno_location() } else { 0 };
    let _ = libc::close(fd);
    if n < 0 {
        return err;
    }
    0
}
