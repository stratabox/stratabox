//! Process liveness, mount-safety, and atomic removal helpers for orphan directory GC.

use crate::orphan_gc::dir_gc::OrphanCleanupReport;
use crate::orphan_gc::mountinfo::build_path_prefixes;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub(super) fn live_firecracker_references_dir(dir: &Path) -> bool {
    let prefixes = build_path_prefixes(dir);
    if prefixes.is_empty() {
        return false;
    }
    let Ok(proc_rd) = fs::read_dir("/proc") else {
        return false;
    };
    for ent in proc_rd.flatten() {
        let name_os = ent.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(cmdline) = fs::read(ent.path().join("cmdline")) else {
            continue;
        };
        if firecracker_cmdline_references_prefixes(&cmdline, &prefixes) {
            return true;
        }
    }
    false
}

pub(crate) fn firecracker_cmdline_references_prefixes(
    cmdline: &[u8],
    prefixes: &[PathBuf],
) -> bool {
    let mut args = cmdline.split(|&b| b == 0).filter(|s| !s.is_empty());
    let Some(first) = args.next() else {
        return false;
    };
    let arg0 = String::from_utf8_lossy(first);
    let bin = Path::new(arg0.as_ref())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(arg0.as_ref());
    let is_fc = bin == "firecracker" || bin.starts_with("firecracker-");
    if !is_fc {
        return false;
    }
    for arg in args {
        let s = String::from_utf8_lossy(arg);
        let candidate = if s.starts_with('/') {
            Some(s.as_ref())
        } else {
            s.split_once('=')
                .map(|(_, v)| v)
                .filter(|v| v.starts_with('/'))
        };
        if let Some(path_str) = candidate {
            let p = Path::new(path_str);
            if prefixes.iter().any(|pref| p.starts_with(pref)) {
                return true;
            }
        }
    }
    false
}

pub(super) fn check_mount_safety<F>(
    candidate: &Path,
    label: &str,
    has_active_mount: &F,
    report: &mut OrphanCleanupReport,
) -> bool
where
    F: Fn(&Path) -> io::Result<bool>,
{
    match has_active_mount(candidate) {
        Ok(true) => {
            tracing::warn!(
                path = %candidate.display(),
                "{label}: skipping directory with active mounts or loop backing files"
            );
            report.skipped_mounted += 1;
            false
        }
        Ok(false) => true,
        Err(e) => {
            tracing::warn!(
                path = %candidate.display(),
                error = %e,
                "{label}: failed checking mountinfo, skipping conservatively"
            );
            report.errors += 1;
            false
        }
    }
}

pub(super) fn remove_and_record(
    candidate: &Path,
    label: &str,
    is_legacy: bool,
    report: &mut OrphanCleanupReport,
) {
    match remove_orphan_dir(candidate) {
        Ok(true) => {
            tracing::info!(
                path = %candidate.display(),
                legacy = is_legacy,
                "{label}: removed orphaned directory"
            );
            report.removed += 1;
        }
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(
                path = %candidate.display(),
                legacy = is_legacy,
                error = %e,
                "{label}: failed removing orphaned directory"
            );
            report.errors += 1;
        }
    }
}

fn remove_orphan_dir(dir: &Path) -> io::Result<bool> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => {
            if matches!(
                fs::symlink_metadata(dir),
                Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound
            ) {
                Ok(false)
            } else {
                Err(e)
            }
        }
    }
}
