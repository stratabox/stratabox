//! Hypervisor (`firecracker`, `jailer`, `qemu-system-x86_64` / `qemu-system-aarch64`), guest
//! kernel module `vermagic`, and Docker daemon probes for `stratabox doctor`.

use super::probes::{find_binary, first_non_empty_line, run_command_with_timeout};
use super::{CheckStatus, GuestModuleAudit};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read as _};
use std::path::Path;
use std::time::Duration;
use stratabox_proto::elf::HostArch;
use stratabox_sandbox::{
    default_firecracker_jailer_path, default_firecracker_kernel_path, detect_guest_kernel_release,
    load_guest_kernel_modules, parse_module_vermagic_release, DEFAULT_FIRECRACKER_BIN,
};

/// Verify guest `.ko` modules contain `vsock`, `erofs`, `overlay`, `pmem` with matching `vermagic`.
pub fn evaluate_guest_modules(
    expected_release: &str,
    modules: &[(String, Vec<u8>)],
) -> GuestModuleAudit {
    evaluate_guest_modules_with_builtins(expected_release, modules, &[])
}

/// Verify required guest driver families (`vsock`, `erofs`, `overlay`, `pmem`) are satisfied either
/// by built-in (`=y`) kernel drivers or matching `.ko` modules (all staged `.ko` modules still have
/// their `vermagic` strictly checked against `expected_release`).
pub fn evaluate_guest_modules_with_builtins(
    expected_release: &str,
    modules: &[(String, Vec<u8>)],
    builtin_families: &[&str],
) -> GuestModuleAudit {
    let mut found_vsock = false;
    let mut found_erofs = false;
    let mut found_overlay = false;
    let mut found_pmem = false;
    let mut mismatches = Vec::new();

    for family in builtin_families {
        match family.to_ascii_lowercase().as_str() {
            "vsock" => found_vsock = true,
            "erofs" => found_erofs = true,
            "overlay" | "overlayfs" => found_overlay = true,
            "pmem" | "virtio_pmem" => found_pmem = true,
            _ => {}
        }
    }

    for (name, bytes) in modules {
        let lower = name.to_ascii_lowercase();
        let is_tracked = if lower == "vsock.ko" || lower.contains("vsock") {
            found_vsock = true;
            true
        } else if lower == "erofs.ko" {
            found_erofs = true;
            true
        } else if lower == "overlay.ko" {
            found_overlay = true;
            true
        } else if lower.contains("pmem") {
            found_pmem = true;
            true
        } else {
            false
        };

        if is_tracked {
            if let Some(mod_rel) = parse_module_vermagic_release(bytes) {
                if mod_rel != expected_release {
                    mismatches.push(format!(
                        "{name} (vermagic={mod_rel}, expected={expected_release})"
                    ));
                }
            }
        }
    }

    let mut found_families = Vec::new();
    let mut missing_families = Vec::new();
    for (label, present) in [
        ("vsock", found_vsock),
        ("erofs", found_erofs),
        ("overlay", found_overlay),
        ("pmem", found_pmem),
    ] {
        if present {
            found_families.push(label);
        } else {
            missing_families.push(label);
        }
    }

    GuestModuleAudit {
        found_families,
        missing_families,
        vermagic_mismatches: mismatches,
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn parse_builtin_families_from_modules_txt(content: &str) -> BTreeSet<&'static str> {
    let mut found = BTreeSet::new();
    for line in content.lines() {
        let trimmed = line.trim().trim_start_matches('#').trim();
        for sep in ['=', ':'] {
            if let Some((k, v)) = trimmed.split_once(sep) {
                let key = k.trim().to_ascii_lowercase();
                if matches!(key.as_str(), "builtin" | "built-in" | "builtin_drivers") {
                    for raw_tok in v.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                        match raw_tok.trim().to_ascii_lowercase().as_str() {
                            "vsock" | "virtio_vsock" => {
                                found.insert("vsock");
                            }
                            "erofs" => {
                                found.insert("erofs");
                            }
                            "overlay" | "overlayfs" => {
                                found.insert("overlay");
                            }
                            "pmem" | "virtio_pmem" => {
                                found.insert("pmem");
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    found
}

fn scan_kernel_image_for_builtin_families(kernel_path: &Path) -> BTreeSet<&'static str> {
    const MAX_SCAN_BYTES: u64 = 128 * 1024 * 1024;
    const CHUNK_SIZE: usize = 64 * 1024;
    const OVERLAP: usize = 64;

    let mut found = BTreeSet::new();
    let Ok(mut file) = fs::File::open(kernel_path) else {
        return found;
    };
    let Ok(meta) = file.metadata() else {
        return found;
    };
    let mut remaining = meta.len().min(MAX_SCAN_BYTES);
    let mut buf = vec![0u8; OVERLAP + CHUNK_SIZE];
    let mut carry = 0usize;

    while remaining > 0 && found.len() < 4 {
        let to_read = remaining.min(CHUNK_SIZE as u64) as usize;
        let n = loop {
            match file.read(&mut buf[carry..carry + to_read]) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return found,
            }
        };
        if n == 0 {
            break;
        }
        remaining -= n as u64;
        let window_len = carry + n;
        {
            let window = &buf[..window_len];

            if !found.contains("vsock")
                && (contains_subslice(window, b"virtio_vsock")
                    || contains_subslice(window, b"vmw_vsock_virtio_transport"))
            {
                found.insert("vsock");
            }
            if !found.contains("erofs")
                && (contains_subslice(window, b"\0erofs\0") || contains_subslice(window, b"erofs:"))
            {
                found.insert("erofs");
            }
            if !found.contains("overlay") && contains_subslice(window, b"overlayfs") {
                found.insert("overlay");
            }
            if !found.contains("pmem") && contains_subslice(window, b"virtio_pmem") {
                found.insert("pmem");
            }
        }

        carry = window_len.min(OVERLAP);
        if carry > 0 {
            buf.copy_within(window_len - carry..window_len, 0);
        }
    }

    found
}

/// Detect core guest driver families (`vsock`, `erofs`, `overlay`, `pmem`) compiled built-in (`=y`)
/// in `kernel_path`, inspecting both the uncompressed ELF `vmlinux` image and any sibling
/// `modules.txt` `builtin=` declaration.
pub fn detect_builtin_guest_driver_families(kernel_path: &Path) -> Vec<&'static str> {
    let mut found = scan_kernel_image_for_builtin_families(kernel_path);

    let mut sibling_dirs = Vec::new();
    if let Some(parent) = kernel_path.parent() {
        sibling_dirs.push(if parent.as_os_str().is_empty() {
            Path::new(".").to_path_buf()
        } else {
            parent.to_path_buf()
        });
    }
    if let Ok(canon) = fs::canonicalize(kernel_path) {
        if let Some(parent) = canon.parent() {
            if !sibling_dirs.iter().any(|d| d == parent) {
                sibling_dirs.push(parent.to_path_buf());
            }
        }
    }

    for dir in sibling_dirs {
        let manifest = dir.join("modules.txt");
        if let Ok(text) = fs::read_to_string(&manifest) {
            found.extend(parse_builtin_families_from_modules_txt(&text));
        }
    }

    ["vsock", "erofs", "overlay", "pmem"]
        .into_iter()
        .filter(|fam| found.contains(fam))
        .collect()
}

/// Check Firecracker binary, `jailer`, guest `vmlinux` kernel release, and `.ko` `vermagic`.
pub(super) fn check_firecracker_stack() -> (CheckStatus, String, Option<String>) {
    let fc_bin = find_binary(
        "firecracker",
        &[
            DEFAULT_FIRECRACKER_BIN,
            "/usr/local/bin/firecracker",
            "/usr/bin/firecracker",
        ],
    );
    let Some(fc_bin) = fc_bin else {
        return (
            CheckStatus::Warn,
            "firecracker binary not found (MicroVM backend unavailable)".to_string(),
            Some(
                "Install Firecracker v1.18+ to /usr/local/bin/firecracker (see docs/firecracker_notes.md)"
                    .to_string(),
            ),
        );
    };

    let fc_ver = run_command_with_timeout(&fc_bin, &["--version"], Duration::from_millis(500))
        .ok()
        .filter(|o| o.success)
        .and_then(|o| first_non_empty_line(&o.stdout, &o.stderr))
        .unwrap_or_else(|| fc_bin.display().to_string());

    let jailer_path = default_firecracker_jailer_path();
    let jailer_ok = jailer_path.is_file();

    let kernel_path = default_firecracker_kernel_path();
    let kernel_ok = kernel_path.is_file();

    let mut issues: Vec<String> = Vec::new();
    let mut fixes: Vec<String> = Vec::new();

    if !jailer_ok {
        issues.push(format!("jailer missing at {}", jailer_path.display()));
        fixes.push(
            "place Firecracker jailer at var/firecracker/jailer or set STRATABOX_FIRECRACKER_JAILER"
                .to_string(),
        );
    }

    let guest_rel = if kernel_ok {
        detect_guest_kernel_release(&kernel_path)
    } else {
        issues.push(format!(
            "guest vmlinux missing at {}",
            kernel_path.display()
        ));
        fixes.push(
            "place uncompressed guest vmlinux at var/firecracker/vmlinux or set STRATABOX_FIRECRACKER_KERNEL"
                .to_string(),
        );
        None
    };

    let module_summary = if let Some(ref rel) = guest_rel {
        let modules = load_guest_kernel_modules(&kernel_path);
        let builtins = detect_builtin_guest_driver_families(&kernel_path);
        let audit = evaluate_guest_modules_with_builtins(rel, &modules, &builtins);
        if !audit.missing_families.is_empty() {
            issues.push(format!(
                "missing guest .ko modules for {rel}: {}",
                audit.missing_families.join(", ")
            ));
            fixes.push(format!(
                "install linux-modules-{rel}, stage matching .ko files in var/firecracker/modules/, or build built-in vmlinux via deploy/firecracker-kernel/build-vmlinux.sh"
            ));
        }
        if !audit.vermagic_mismatches.is_empty() {
            issues.push(format!(
                "vermagic mismatch: {}",
                audit.vermagic_mismatches.join("; ")
            ));
            fixes.push(format!(
                "refresh var/firecracker/modules/*.ko from /lib/modules/{rel}/"
            ));
        }
        if audit.is_ok() {
            if modules.is_empty() && !builtins.is_empty() {
                format!("built-in drivers ok ({})", audit.found_families.join(","))
            } else if !builtins.is_empty() {
                format!(
                    "drivers ok ({}; built-in={}; vermagic={rel})",
                    audit.found_families.join(","),
                    builtins.join(","),
                )
            } else {
                format!(
                    "modules ok ({}; vermagic={rel})",
                    audit.found_families.join(",")
                )
            }
        } else {
            format!("modules found: {}", audit.found_families.join(","))
        }
    } else if kernel_ok {
        issues.push(format!(
            "unable to detect guest kernel release from {}",
            kernel_path.display()
        ));
        fixes.push(
            "ensure var/firecracker/vmlinux is a valid Linux kernel image with sibling modules.txt"
                .to_string(),
        );
        "modules unchecked".to_string()
    } else {
        "modules unchecked".to_string()
    };

    if issues.is_empty() {
        (
            CheckStatus::Pass,
            format!(
                "{fc_ver}, jailer={}, vmlinux={} ({}), {module_summary}",
                jailer_path.display(),
                kernel_path.display(),
                guest_rel.as_deref().unwrap_or("unknown"),
            ),
            None,
        )
    } else {
        (
            CheckStatus::Warn,
            format!("{fc_ver}; {}", issues.join("; ")),
            Some(fixes.join(" && ")),
        )
    }
}

pub(crate) const fn qemu_probe_spec_for_arch(
    arch: HostArch,
) -> (&'static str, &'static [&'static str], &'static str) {
    match arch {
        HostArch::X86_64 => (
            "qemu-system-x86_64",
            &[
                "/usr/bin/qemu-system-x86_64",
                "/usr/local/bin/qemu-system-x86_64",
            ],
            "qemu-system-x86",
        ),
        HostArch::Aarch64 => (
            "qemu-system-aarch64",
            &[
                "/usr/bin/qemu-system-aarch64",
                "/usr/local/bin/qemu-system-aarch64",
            ],
            "qemu-system-arm",
        ),
    }
}

/// Check QEMU binary (`qemu-system-x86_64` / `qemu-system-aarch64`) and `vhost_vsock` kernel module.
pub(super) fn check_qemu_and_vsock() -> (CheckStatus, String, Option<String>) {
    check_qemu_and_vsock_for_arch(HostArch::current())
}

pub(crate) fn check_qemu_and_vsock_for_arch(arch: HostArch) -> (CheckStatus, String, Option<String>) {
    let (bin_name, candidates, apt_pkg) = qemu_probe_spec_for_arch(arch);
    let qemu_bin = find_binary(bin_name, candidates);
    let qemu_ver = qemu_bin.as_deref().and_then(|bin| {
        run_command_with_timeout(bin, &["--version"], Duration::from_millis(500))
            .ok()
            .filter(|o| o.success)
            .and_then(|o| first_non_empty_line(&o.stdout, &o.stderr))
    });
    let vsock_ready = is_vhost_vsock_available();

    match (qemu_ver, vsock_ready) {
        (Some(ver), true) => (
            CheckStatus::Pass,
            format!("{ver}, vhost_vsock ready (/dev/vhost-vsock)"),
            None,
        ),
        (None, false) => (
            CheckStatus::Warn,
            format!("{bin_name} not found and vhost_vsock not loaded (FullVM optional)"),
            Some(format!(
                "sudo apt-get install -y {apt_pkg} && sudo modprobe vhost_vsock"
            )),
        ),
        (None, true) => (
            CheckStatus::Warn,
            format!("{bin_name} not found (vhost_vsock ready; FullVM optional)"),
            Some(format!("sudo apt-get install -y {apt_pkg}")),
        ),
        (Some(ver), false) => (
            CheckStatus::Warn,
            format!("{ver} found, but vhost_vsock kernel module is not loaded (FullVM optional)"),
            Some("sudo modprobe vhost_vsock".to_string()),
        ),
    }
}

fn is_vhost_vsock_available() -> bool {
    if Path::new("/dev/vhost-vsock").exists() || Path::new("/sys/module/vhost_vsock").is_dir() {
        return true;
    }
    if let Ok(modules) = fs::read_to_string("/proc/modules") {
        if modules.lines().any(|l| l.starts_with("vhost_vsock ")) {
            return true;
        }
    }
    false
}

/// Check Docker daemon connectivity with a 1.5 s timeout (`WARN` if unreachable).
pub(super) fn check_docker_daemon() -> (CheckStatus, String, Option<String>) {
    let Some(docker_bin) = find_binary("docker", &["/usr/bin/docker", "/usr/local/bin/docker"])
    else {
        return (
            CheckStatus::Warn,
            "docker CLI not found (OCI tarballs & local layers still work)".to_string(),
            Some("sudo apt-get install -y docker.io && sudo systemctl start docker".to_string()),
        );
    };

    match run_command_with_timeout(
        &docker_bin,
        &["info", "--format", "{{.ServerVersion}}"],
        Duration::from_millis(1500),
    ) {
        Ok(out) if out.success => {
            let ver = first_non_empty_line(&out.stdout, &out.stderr)
                .unwrap_or_else(|| "connected".to_string());
            (
                CheckStatus::Pass,
                format!("docker daemon reachable (server {ver})"),
                None,
            )
        }
        Ok(out) if out.timed_out => (
            CheckStatus::Warn,
            "docker info timed out after 1.5s (OCI tarballs & local layers still work)".to_string(),
            Some("sudo systemctl start docker".to_string()),
        ),
        Ok(out) => {
            let detail = first_non_empty_line(&out.stderr, &out.stdout)
                .unwrap_or_else(|| "daemon unreachable".to_string());
            (
                CheckStatus::Warn,
                format!("docker daemon unreachable ({detail}; OCI/local layers still work)"),
                Some("sudo systemctl start docker".to_string()),
            )
        }
        Err(err) => (
            CheckStatus::Warn,
            format!("failed running docker info ({err}; OCI/local layers still work)"),
            Some("sudo systemctl start docker".to_string()),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qemu_probe_spec_selects_aarch64_and_x86_64_binaries_and_apt_packages() {
        let (arm_bin, arm_cands, arm_pkg) = qemu_probe_spec_for_arch(HostArch::Aarch64);
        assert_eq!(arm_bin, "qemu-system-aarch64");
        assert!(arm_cands.contains(&"/usr/bin/qemu-system-aarch64"));
        assert_eq!(arm_pkg, "qemu-system-arm");

        let (x86_bin, x86_cands, x86_pkg) = qemu_probe_spec_for_arch(HostArch::X86_64);
        assert_eq!(x86_bin, "qemu-system-x86_64");
        assert!(x86_cands.contains(&"/usr/bin/qemu-system-x86_64"));
        assert_eq!(x86_pkg, "qemu-system-x86");
    }
}
