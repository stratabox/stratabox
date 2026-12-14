//! Non-destructive host block-storage (`ublk` vs `ublk_drv` module vs `fuse + /dev/loop`
//! fallback) and Firecracker chroot `MS_NODEV` readiness checks for `stratabox doctor`.

use crate::doctor::CheckStatus;
use nix::libc;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use stratabox_sandbox::DEFAULT_JAILER_CHROOT_BASE_DIR;

const ST_NODEV_FLAG: u64 = 4;

/// Probe host `ublk` and `fuse + /dev/loop` fallback readiness against standard host paths.
pub(crate) fn check_host_block_storage_readiness(
    kernel_release: &str,
) -> (CheckStatus, String, Option<String>) {
    check_block_storage_readiness_in(
        Path::new("/dev/ublk-control"),
        Path::new("/lib/modules"),
        kernel_release,
        Path::new("/dev/fuse"),
        Path::new("/dev/loop-control"),
    )
}

/// Non-destructively classify Linux `ublk` (`/dev/ublk-control` accessible vs `ublk_drv` module
/// present under `<modules_root>/<kernel_release>` vs `fuse + /dev/loop` fallback).
pub fn check_block_storage_readiness_in(
    ublk_control: &Path,
    modules_root: &Path,
    kernel_release: &str,
    fuse_dev: &Path,
    loop_control: &Path,
) -> (CheckStatus, String, Option<String>) {
    let fuse_ok = is_rw_accessible(fuse_dev);
    let loop_ok = is_rw_accessible(loop_control);
    let fallback_ready = fuse_ok && loop_ok;

    if ublk_control.exists() {
        match OpenOptions::new().read(true).write(true).open(ublk_control) {
            Ok(_) => {
                let fb_note = if fallback_ready {
                    ", fuse+loop fallback ready"
                } else {
                    ""
                };
                return (
                    CheckStatus::Pass,
                    format!("ublk ready ({} rw{fb_note})", ublk_control.display()),
                    None,
                );
            }
            Err(err) => {
                if fallback_ready {
                    return (
                        CheckStatus::Warn,
                        format!(
                            "{} inaccessible ({err}); falling back to fuse + /dev/loop",
                            ublk_control.display()
                        ),
                        Some("sudo chmod 660 /dev/ublk-control".to_string()),
                    );
                }
                return (
                    CheckStatus::Warn,
                    format!(
                        "{} inaccessible ({err}) and fuse + /dev/loop fallback unavailable",
                        ublk_control.display()
                    ),
                    Some(
                        "sudo chmod 660 /dev/ublk-control || sudo modprobe fuse loop".to_string(),
                    ),
                );
            }
        }
    }

    let mod_present = has_ublk_drv_module_in(modules_root, kernel_release);
    if mod_present {
        if fallback_ready {
            (
                CheckStatus::Warn,
                format!(
                    "ublk_drv module present under {}/{kernel_release} (not loaded); using fuse + /dev/loop fallback",
                    modules_root.display()
                ),
                Some("sudo modprobe ublk_drv".to_string()),
            )
        } else {
            (
                CheckStatus::Warn,
                format!(
                    "ublk_drv module present under {}/{kernel_release} (not loaded) and fuse + /dev/loop fallback unavailable",
                    modules_root.display()
                ),
                Some("sudo modprobe ublk_drv".to_string()),
            )
        }
    } else if fallback_ready {
        (
            CheckStatus::Pass,
            format!(
                "ublk not present in {}/{kernel_release}; fuse + /dev/loop fallback ready",
                modules_root.display()
            ),
            None,
        )
    } else {
        (
            CheckStatus::Warn,
            format!(
                "ublk unavailable and fuse + /dev/loop fallback inaccessible ({}, {})",
                fuse_dev.display(),
                loop_control.display()
            ),
            Some("sudo modprobe ublk_drv || sudo modprobe fuse loop".to_string()),
        )
    }
}

/// Check whether `ublk_drv` is packaged as a loadable or built-in kernel module under
/// `<modules_root>/<kernel_release>`.
pub fn has_ublk_drv_module_in(modules_root: &Path, kernel_release: &str) -> bool {
    let rel = kernel_release.trim();
    if rel.is_empty() || rel == "unknown" {
        return false;
    }
    let rel_dir = modules_root.join(rel);
    if !rel_dir.is_dir() {
        return false;
    }

    let blk_dir = rel_dir.join("kernel/drivers/block");
    for candidate in [
        "ublk_drv.ko",
        "ublk_drv.ko.zst",
        "ublk_drv.ko.xz",
        "ublk_drv.ko.gz",
    ] {
        if blk_dir.join(candidate).is_file() {
            return true;
        }
    }

    for index_name in ["modules.dep", "modules.builtin"] {
        if let Ok(contents) = fs::read_to_string(rel_dir.join(index_name)) {
            if contents.lines().any(|line| line.contains("ublk_drv.ko")) {
                return true;
            }
        }
    }
    false
}

/// Check that the configured or default Firecracker chroot base mount does not carry `MS_NODEV`.
pub(crate) fn check_default_firecracker_chroot_nodev() -> (CheckStatus, String, Option<String>) {
    let configured = std::env::var("STRATABOX_FIRECRACKER_CHROOT_BASE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_JAILER_CHROOT_BASE_DIR));
    check_chroot_base_not_nodev(&configured)
}

/// Validate that the filesystem backing `chroot_base` (or its nearest existing ancestor directory)
/// is not mounted with `MS_NODEV` (`nodev`).
pub fn check_chroot_base_not_nodev(chroot_base: &Path) -> (CheckStatus, String, Option<String>) {
    let probe_dir = nearest_existing_ancestor(chroot_base).unwrap_or_else(|| Path::new("/"));
    let Ok(cpath) = CString::new(probe_dir.as_os_str().as_bytes()) else {
        return (
            CheckStatus::Warn,
            format!(
                "chroot base {} contains invalid path bytes",
                chroot_base.display()
            ),
            None,
        );
    };

    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } != 0 {
        return (
            CheckStatus::Warn,
            format!(
                "unable to query statvfs flags on Firecracker chroot base {} (probed {})",
                chroot_base.display(),
                probe_dir.display()
            ),
            None,
        );
    }

    evaluate_chroot_base_statvfs_flag(chroot_base, probe_dir, st.f_flag as u64)
}

pub fn evaluate_chroot_base_statvfs_flag(
    chroot_base: &Path,
    probed_dir: &Path,
    f_flag: u64,
) -> (CheckStatus, String, Option<String>) {
    if (f_flag & ST_NODEV_FLAG) != 0 {
        (
            CheckStatus::Warn,
            format!(
                "Firecracker chroot base {} (mount {}) carries MS_NODEV ('nodev'); jailed block devices (/dev/ublkb*, /dev/loop*) cannot be opened",
                chroot_base.display(),
                probed_dir.display()
            ),
            Some(
                "pass --firecracker-chroot-base /var/tmp/stratabox-jailer (on a mount without 'nodev')"
                    .to_string(),
            ),
        )
    } else {
        (
            CheckStatus::Pass,
            format!(
                "Firecracker chroot base {} mount allows block devices (no MS_NODEV)",
                chroot_base.display()
            ),
            None,
        )
    }
}

fn nearest_existing_ancestor(path: &Path) -> Option<&Path> {
    path.ancestors().find(|anc| !anc.as_os_str().is_empty() && anc.exists())
}

fn is_rw_accessible(path: &Path) -> bool {
    path.exists()
        && OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn ublk_readiness_distinguishes_accessible_unloaded_module_and_fuse_loop_fallback() {
        let tmp = TempDir::new().unwrap();
        let rel = "7.0.0-48-generic";
        let mod_root = tmp.path().join("modules");
        let ublk_ctrl = tmp.path().join("ublk-control");
        let fuse_dev = tmp.path().join("fuse");
        let loop_ctrl = tmp.path().join("loop-control");

        // 1. Neither ublk nor fallback devices exist -> Warn with modprobe fix.
        let (st1, msg1, fix1) =
            check_block_storage_readiness_in(&ublk_ctrl, &mod_root, rel, &fuse_dev, &loop_ctrl);
        assert_eq!(st1, CheckStatus::Warn);
        assert!(msg1.contains("fallback inaccessible"), "msg1={msg1}");
        assert!(fix1.as_deref().unwrap().contains("modprobe"));

        // 2. Fallback (`fuse + loop-control`) accessible, no `ublk_drv` module -> Pass on fallback.
        fs::write(&fuse_dev, b"").unwrap();
        fs::write(&loop_ctrl, b"").unwrap();
        let (st2, msg2, fix2) =
            check_block_storage_readiness_in(&ublk_ctrl, &mod_root, rel, &fuse_dev, &loop_ctrl);
        assert_eq!(st2, CheckStatus::Pass);
        assert!(msg2.contains("fuse + /dev/loop fallback ready"), "msg2={msg2}");
        assert!(fix2.is_none());

        // 3. `ublk_drv.ko.zst` present in `/lib/modules/<rel>` while `/dev/ublk-control` absent ->
        //    Warn recommending `sudo modprobe ublk_drv` while noting fallback.
        let blk_dir = mod_root.join(rel).join("kernel/drivers/block");
        fs::create_dir_all(&blk_dir).unwrap();
        fs::write(blk_dir.join("ublk_drv.ko.zst"), b"zstd-ko").unwrap();
        assert!(has_ublk_drv_module_in(&mod_root, rel));
        let (st3, msg3, fix3) =
            check_block_storage_readiness_in(&ublk_ctrl, &mod_root, rel, &fuse_dev, &loop_ctrl);
        assert_eq!(st3, CheckStatus::Warn);
        assert!(msg3.contains("ublk_drv module present"), "msg3={msg3}");
        assert!(msg3.contains("fuse + /dev/loop fallback"), "msg3={msg3}");
        assert_eq!(fix3.as_deref(), Some("sudo modprobe ublk_drv"));

        // Also check `modules.dep` discovery when module resides at a non-standard subpath.
        let alt_rel = "7.0.0-49-custom";
        let alt_dir = mod_root.join(alt_rel);
        fs::create_dir_all(&alt_dir).unwrap();
        fs::write(
            alt_dir.join("modules.dep"),
            "updates/ublk_drv.ko.xz:\nkernel/fs/erofs/erofs.ko:\n",
        )
        .unwrap();
        assert!(has_ublk_drv_module_in(&mod_root, alt_rel));

        // 4. `/dev/ublk-control` present and R/W accessible -> Pass.
        fs::write(&ublk_ctrl, b"").unwrap();
        let (st4, msg4, fix4) =
            check_block_storage_readiness_in(&ublk_ctrl, &mod_root, rel, &fuse_dev, &loop_ctrl);
        assert_eq!(st4, CheckStatus::Pass);
        assert!(msg4.contains("ublk ready"), "msg4={msg4}");
        assert!(fix4.is_none());
    }

    #[test]
    fn chroot_base_ms_nodev_validation_detects_nodev_and_passes_clean_mounts() {
        let chroot = Path::new("/tmp/stratabox-jailer");
        let (st_bad, msg_bad, fix_bad) =
            evaluate_chroot_base_statvfs_flag(chroot, Path::new("/tmp"), ST_NODEV_FLAG | 2);
        assert_eq!(st_bad, CheckStatus::Warn);
        assert!(msg_bad.contains("MS_NODEV"));
        assert!(msg_bad.contains("/dev/ublkb*"));
        assert!(fix_bad
            .as_deref()
            .unwrap()
            .contains("--firecracker-chroot-base"));

        let good_chroot = Path::new("/var/tmp/stratabox-jailer");
        let (st_ok, msg_ok, fix_ok) =
            evaluate_chroot_base_statvfs_flag(good_chroot, Path::new("/var/tmp"), 4096);
        assert_eq!(st_ok, CheckStatus::Pass);
        assert!(msg_ok.contains("no MS_NODEV"));
        assert!(fix_ok.is_none());

        if Path::new("/proc").is_dir() {
            let (st_proc, msg_proc, _) =
                check_chroot_base_not_nodev(Path::new("/proc/nonexistent-jailer-subpath"));
            assert_eq!(st_proc, CheckStatus::Warn);
            assert!(msg_proc.contains("MS_NODEV"), "msg_proc={msg_proc}");
        }
    }
}
