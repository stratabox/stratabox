//! `stratabox doctor` — Fast (< 1 s), non-destructive host diagnostics for StrataBox.
//!
//! Checks Linux kernel/cgroup v2, `/dev/kvm`, `/dev/net/tun` + `nft`, `mkfs.erofs`,
//! static musl `stratabox-agent`, Firecracker + `jailer` + guest `vmlinux` & `.ko` `vermagic`,
//! QEMU + `vhost_vsock`, Docker daemon connectivity (1.5 s timeout), and leftover orphan
//! host resources. Emits color-free `PASS` / `WARN` / `FAIL` lines with copy-pasteable fix
//! commands, and exits `0` iff zero `FAIL`s are reported.

mod orphans;
mod probes;
#[cfg(test)]
mod tests;
mod vm_probes;

pub use orphans::{check_orphan_resources_in, check_orphan_resources_with_locks_in};
pub use probes::{check_agent_binary_at, check_kernel_and_cgroup_in, parse_kernel_major_minor};
pub use vm_probes::evaluate_guest_modules;

use crate::bootstrap::discover_existing_agent_binary;
use probes::{check_kvm_device, check_mkfs_erofs, check_tun_and_nft, read_host_kernel_release};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, Instant};
use stratabox_storage::CGROUP_OWNER_LOCK_DIR;
use vm_probes::{check_docker_daemon, check_firecracker_stack, check_qemu_and_vsock};

/// Result severity of a single host diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// Structured output for one diagnostic probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_command: Option<String>,
    pub duration_ms: u64,
}

/// Full report produced by [`run_host_doctor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub duration_ms: u64,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn from_checks(checks: Vec<DoctorCheck>, total_duration: Duration) -> Self {
        let passed = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Pass)
            .count();
        let warned = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count();
        let failed = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count();
        Self {
            ok: failed == 0,
            duration_ms: total_duration.as_millis() as u64,
            passed,
            warned,
            failed,
            checks,
        }
    }

    /// Exit code contract: `0` when 0 `FAIL`s exist (even with `WARN`s), `1` if any `FAIL`.
    pub fn exit_code(&self) -> i32 {
        if self.failed == 0 {
            0
        } else {
            1
        }
    }
}

/// Summary of verifying guest `.ko` modules against a guest `vmlinux` release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestModuleAudit {
    pub found_families: Vec<&'static str>,
    pub missing_families: Vec<&'static str>,
    pub vermagic_mismatches: Vec<String>,
}

impl GuestModuleAudit {
    pub fn is_ok(&self) -> bool {
        self.missing_families.is_empty() && self.vermagic_mismatches.is_empty()
    }
}

/// Run all 9 non-destructive host checks and return a structured [`DoctorReport`].
pub fn run_host_doctor() -> DoctorReport {
    let started = Instant::now();
    let checks = vec![
        timed_check("kernel_cgroup_v2", || {
            let release = read_host_kernel_release();
            check_kernel_and_cgroup_in(&release, Path::new("/sys/fs/cgroup/cgroup.controllers"))
        }),
        timed_check("kvm", || check_kvm_device(Path::new("/dev/kvm"))),
        timed_check("net_tun_nft", || {
            check_tun_and_nft(Path::new("/dev/net/tun"))
        }),
        timed_check("mkfs_erofs", check_mkfs_erofs),
        timed_check("static_musl_agent", || {
            let discovered = discover_existing_agent_binary(None);
            check_agent_binary_at(discovered.as_deref())
        }),
        timed_check("firecracker_microvm", check_firecracker_stack),
        timed_check("qemu_fullvm", check_qemu_and_vsock),
        timed_check("docker_daemon", check_docker_daemon),
        timed_check("orphan_resources", || {
            let tmp_dir = std::env::temp_dir();
            check_orphan_resources_with_locks_in(
                Path::new("/var/tmp"),
                &tmp_dir,
                Path::new("/var/tmp/stratabox-jailer/firecracker"),
                Path::new("/sys/fs/cgroup"),
                Path::new(CGROUP_OWNER_LOCK_DIR),
            )
        }),
    ];
    DoctorReport::from_checks(checks, started.elapsed())
}

/// Render a color-free human-readable diagnostic report with copy-pasteable fix commands.
pub fn render_doctor_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str("StrataBox Host Doctor\n");
    out.push_str("---------------------\n");

    let name_width = report
        .checks
        .iter()
        .map(|c| c.name.len())
        .max()
        .unwrap_or(16)
        .max(16);

    for check in &report.checks {
        out.push_str(&format!(
            "[{}] {:<width$}  {}\n",
            check.status.as_str(),
            check.name,
            check.message,
            width = name_width,
        ));
        if let Some(fix) = &check.fix_command {
            if check.status != CheckStatus::Pass {
                out.push_str(&format!("       fix: {fix}\n"));
            }
        }
    }

    out.push_str(&format!(
        "\nSummary: {} passed, {} warnings, {} failed ({} ms)\n",
        report.passed, report.warned, report.failed, report.duration_ms
    ));
    out
}

fn timed_check<F>(name: &str, f: F) -> DoctorCheck
where
    F: FnOnce() -> (CheckStatus, String, Option<String>),
{
    let t0 = Instant::now();
    let (status, message, fix_command) = f();
    DoctorCheck {
        name: name.to_string(),
        status,
        message,
        fix_command,
        duration_ms: t0.elapsed().as_millis() as u64,
    }
}
