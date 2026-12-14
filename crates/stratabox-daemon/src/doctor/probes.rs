//! Host kernel, cgroup v2, device node, EROFS/block storage toolchain, and static agent probes for `stratabox doctor`.

pub(crate) mod storage;

use super::CheckStatus;
use crate::bootstrap::STATIC_AGENT_BUILD_HINT;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use stratabox_proto::elf::inspect_elf_linkage;

pub(super) fn read_host_kernel_release() -> String {
    if let Ok(rel) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let trimmed = rel.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(out) = run_command_with_timeout("uname", &["-r"], Duration::from_millis(500)) {
        if out.success {
            let trimmed = out.stdout.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "unknown".to_string()
}

/// Parse `(major, minor)` from a Linux kernel release string such as `"7.0.0-44-generic"`.
pub fn parse_kernel_major_minor(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if minor_digits.is_empty() {
        return None;
    }
    let minor: u32 = minor_digits.parse().ok()?;
    Some((major, minor))
}

/// Check kernel version and unified cgroup v2 controllers.
pub fn check_kernel_and_cgroup_in(
    kernel_release: &str,
    controllers_path: &Path,
) -> (CheckStatus, String, Option<String>) {
    let Ok(raw_controllers) = fs::read_to_string(controllers_path) else {
        return (
            CheckStatus::Fail,
            format!(
                "Linux {kernel_release}; cgroup v2 missing ({} not found)",
                controllers_path.display()
            ),
            Some(
                "sudo mount -t cgroup2 none /sys/fs/cgroup  # or boot with systemd.unified_cgroup_hierarchy=1"
                    .to_string(),
            ),
        );
    };

    let controllers: BTreeSet<&str> = raw_controllers.split_whitespace().collect();
    let required = ["cpu", "memory", "pids"];
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|c| !controllers.contains(c))
        .collect();

    if !missing.is_empty() {
        return (
            CheckStatus::Fail,
            format!(
                "Linux {kernel_release}; cgroup v2 missing required controller(s): {}",
                missing.join(", ")
            ),
            Some(
                "echo '+cpu +memory +pids' | sudo tee /sys/fs/cgroup/cgroup.subtree_control"
                    .to_string(),
            ),
        );
    }

    let ctrl_list = raw_controllers
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(", ");
    if let Some((major, minor)) = parse_kernel_major_minor(kernel_release) {
        if (major, minor) < (6, 12) {
            return (
                CheckStatus::Warn,
                format!(
                    "Linux {kernel_release} (< 6.12 recommended for loop-free EROFS); cgroup v2 active ({ctrl_list})"
                ),
                Some(
                    "Upgrade to Linux 6.12+ (or ensure erofs/loop modules are loaded via `sudo modprobe erofs loop`)"
                        .to_string(),
                ),
            );
        }
    }

    (
        CheckStatus::Pass,
        format!("Linux {kernel_release}, cgroup v2 active ({ctrl_list})"),
        None,
    )
}

/// Check `/dev/kvm` existence and read/write access.
pub(super) fn check_kvm_device(kvm_path: &Path) -> (CheckStatus, String, Option<String>) {
    if !kvm_path.exists() {
        return (
            CheckStatus::Warn,
            format!(
                "{} not found (Container/FnCall work; MicroVM/FullVM unavailable)",
                kvm_path.display()
            ),
            Some("sudo modprobe kvm kvm_intel || sudo modprobe kvm kvm_amd".to_string()),
        );
    }

    match OpenOptions::new().read(true).write(true).open(kvm_path) {
        Ok(_) => (
            CheckStatus::Pass,
            format!("{} exists and is read/write accessible", kvm_path.display()),
            None,
        ),
        Err(err) => (
            CheckStatus::Warn,
            format!(
                "{} exists but read/write access failed ({err}); MicroVM/FullVM unavailable",
                kvm_path.display()
            ),
            Some("sudo usermod -aG kvm \"$USER\" && sudo chmod 660 /dev/kvm".to_string()),
        ),
    }
}

/// Check `/dev/net/tun` and `nft` (`nftables`).
pub(super) fn check_tun_and_nft(tun_path: &Path) -> (CheckStatus, String, Option<String>) {
    let tun_ok = tun_path.exists()
        && OpenOptions::new()
            .read(true)
            .write(true)
            .open(tun_path)
            .is_ok();
    let nft_bin = find_binary("nft", &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]);
    let nft_ver = nft_bin.as_deref().and_then(|bin| {
        run_command_with_timeout(bin, &["--version"], Duration::from_millis(500))
            .ok()
            .filter(|o| o.success)
            .and_then(|o| first_non_empty_line(&o.stdout, &o.stderr))
    });

    match (tun_ok, nft_ver) {
        (true, Some(ver)) => (
            CheckStatus::Pass,
            format!("{} accessible, {ver}", tun_path.display()),
            None,
        ),
        (false, None) => (
            CheckStatus::Fail,
            format!(
                "{} inaccessible and `nft` binary not found",
                tun_path.display()
            ),
            Some("sudo modprobe tun && sudo apt-get install -y nftables".to_string()),
        ),
        (false, Some(ver)) => (
            CheckStatus::Fail,
            format!(
                "{} missing or inaccessible ({ver} found)",
                tun_path.display()
            ),
            Some("sudo modprobe tun && sudo chmod 666 /dev/net/tun".to_string()),
        ),
        (true, None) => (
            CheckStatus::Fail,
            format!(
                "{} accessible, but `nft` (nftables) not found",
                tun_path.display()
            ),
            Some("sudo apt-get install -y nftables".to_string()),
        ),
    }
}

/// Check `mkfs.erofs` (`erofs-utils`) and host `ublk` / `fuse + /dev/loop` block storage readiness.
pub(super) fn check_mkfs_erofs() -> (CheckStatus, String, Option<String>) {
    let release = read_host_kernel_release();
    let (blk_st, blk_msg, blk_fix) = storage::check_host_block_storage_readiness(&release);

    let Some(bin) = find_binary(
        "mkfs.erofs",
        &[
            "/usr/bin/mkfs.erofs",
            "/usr/sbin/mkfs.erofs",
            "/sbin/mkfs.erofs",
        ],
    ) else {
        return (
            CheckStatus::Fail,
            format!("`mkfs.erofs` not found in PATH; {blk_msg}"),
            Some("sudo apt-get install -y erofs-utils".to_string()),
        );
    };

    let (erofs_st, erofs_msg, erofs_fix) = check_mkfs_erofs_at(&bin);
    match erofs_st {
        CheckStatus::Fail => (
            CheckStatus::Fail,
            format!("{erofs_msg}; {blk_msg}"),
            erofs_fix,
        ),
        _ if blk_st != CheckStatus::Pass => (
            blk_st,
            format!("{erofs_msg}; {blk_msg}"),
            blk_fix,
        ),
        _ => (CheckStatus::Pass, format!("{erofs_msg}; {blk_msg}"), None),
    }
}

/// Probe a specific `mkfs.erofs` binary path (`--version` with `--help` fallback for erofs-utils 1.7.x).
pub(super) fn check_mkfs_erofs_at(bin: &Path) -> (CheckStatus, String, Option<String>) {
    let probe = match run_command_with_timeout(bin, &["--version"], Duration::from_millis(500)) {
        Ok(out) if out.success => Ok(out),
        // Ubuntu 24.04 erofs-utils 1.7.x supports `--help` rather than `--version`/`-V`.
        _ => run_command_with_timeout(bin, &["--help"], Duration::from_millis(500)),
    };

    match probe {
        Ok(out) if out.success => {
            let ver = first_non_empty_line(&out.stdout, &out.stderr)
                .unwrap_or_else(|| "mkfs.erofs available".to_string());
            (
                CheckStatus::Pass,
                format!("{ver} ({})", bin.display()),
                None,
            )
        }
        Ok(out) => {
            let detail = first_non_empty_line(&out.stderr, &out.stdout).unwrap_or_default();
            (
                CheckStatus::Fail,
                format!(
                    "`{}` failed --version/--help (code {:?}): {detail}",
                    bin.display(),
                    out.exit_code,
                ),
                Some("sudo apt-get install -y erofs-utils".to_string()),
            )
        }
        Err(err) => (
            CheckStatus::Fail,
            format!("failed executing `{}`: {err}", bin.display()),
            Some("sudo apt-get install -y erofs-utils".to_string()),
        ),
    }
}

/// Check static musl `stratabox-agent` detection and ELF linkage.
pub fn check_agent_binary_at(agent_path: Option<&Path>) -> (CheckStatus, String, Option<String>) {
    let Some(path) = agent_path else {
        return (
            CheckStatus::Fail,
            "stratabox-agent binary not found".to_string(),
            Some(STATIC_AGENT_BUILD_HINT.to_string()),
        );
    };

    match inspect_elf_linkage(path) {
        Ok(info)
            if info.is_elf
                && info.is_static
                && info.interpreter.is_none()
                && info.needed_libs.is_empty() =>
        {
            (
                CheckStatus::Pass,
                format!(
                    "{} (static ELF, 0 PT_INTERP, 0 DT_NEEDED)",
                    path.display()
                ),
                None,
            )
        }
        Ok(info) => (
            CheckStatus::Warn,
            format!(
                "{} is NOT statically linked (PT_INTERP={:?}, DT_NEEDED={:?}); Alpine/musl & scratch images will fail",
                path.display(),
                info.interpreter,
                info.needed_libs
            ),
            Some(STATIC_AGENT_BUILD_HINT.to_string()),
        ),
        Err(err) => (
            CheckStatus::Fail,
            format!("failed inspecting ELF linkage of {}: {err}", path.display()),
            Some(STATIC_AGENT_BUILD_HINT.to_string()),
        ),
    }
}

pub(super) fn find_binary(name: &str, fallbacks: &[&str]) -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for &fb in fallbacks {
        let p = Path::new(fb);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

pub(super) struct CmdRunOutput {
    pub(super) success: bool,
    pub(super) timed_out: bool,
    pub(super) exit_code: Option<i32>,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

pub(super) fn run_command_with_timeout(
    program: impl AsRef<std::ffi::OsStr>,
    args: &[&str],
    timeout: Duration,
) -> std::io::Result<CmdRunOutput> {
    use std::io::Read as _;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            break child.wait()?;
        }
        std::thread::sleep(Duration::from_millis(15));
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();

    Ok(CmdRunOutput {
        success: !timed_out && status.success(),
        timed_out,
        exit_code: status.code(),
        stdout,
        stderr,
    })
}

pub(super) fn first_non_empty_line(primary: &str, secondary: &str) -> Option<String> {
    primary
        .lines()
        .chain(secondary.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
}
