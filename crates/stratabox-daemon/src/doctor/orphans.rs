//! Lock- and liveness-aware orphan host resource auditing for `stratabox doctor`.

use super::CheckStatus;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use stratabox_storage::{
    is_locked_orphan_dir_live, is_stratabox_cgroup_live_in, FALLBACK_EXT4_DIR_PREFIX,
    FC_WORKDIR_DIR_PREFIX, FNCALL_POOL_DIR_PREFIX, STRATABOX_CGROUP_PREFIX,
};

/// Audit orphan host resources (`/var/tmp/stratabox-storage-ext4-*`,
/// `/tmp/stratabox-fncall-pool-*`, `/tmp/stratabox-fc-*`,
/// `/var/tmp/stratabox-jailer/firecracker/*`, `/sys/fs/cgroup/stratabox-*`), ignoring entries
/// owned by live concurrent StrataBox clusters.
pub fn check_orphan_resources_in(
    var_tmp: &Path,
    jailer_fc_dir: &Path,
    cgroup_root: &Path,
) -> (CheckStatus, String, Option<String>) {
    let lock_dir = var_tmp.join("stratabox-cgroup-locks");
    check_orphan_resources_with_locks_in(var_tmp, var_tmp, jailer_fc_dir, cgroup_root, &lock_dir)
}

/// Lock- and liveness-aware orphan resource check with explicit `tmp_dir` and `cgroup_lock_dir`.
///
/// Uses the same `flock(2)` ownership locks and cgroup liveness checks as `orphan_gc` (read-only
/// via `LOCK_SH | LOCK_NB`) plus `/proc` `firecracker` cmdline checks so running `stratabox doctor`
/// alongside an active cluster never emits a false-positive `[WARN] orphan_resources`.
pub fn check_orphan_resources_with_locks_in(
    var_tmp: &Path,
    tmp_dir: &Path,
    jailer_fc_dir: &Path,
    cgroup_root: &Path,
    cgroup_lock_dir: &Path,
) -> (CheckStatus, String, Option<String>) {
    let (orphan_ext4, active_ext4) = classify_matching_entries(
        var_tmp,
        |name| {
            name.starts_with(FALLBACK_EXT4_DIR_PREFIX)
                && name.len() > FALLBACK_EXT4_DIR_PREFIX.len()
        },
        |path, _| is_locked_orphan_dir_live(path),
    );
    let (orphan_fncall, active_fncall) = classify_matching_entries(
        tmp_dir,
        |name| {
            name.starts_with(FNCALL_POOL_DIR_PREFIX) && name.len() > FNCALL_POOL_DIR_PREFIX.len()
        },
        |path, _| is_locked_orphan_dir_live(path),
    );
    let (live_jail_ids, live_fc_paths) = collect_live_firecracker_proc_info();
    let (orphan_fc_workdir, active_fc_workdir) = classify_matching_entries(
        tmp_dir,
        |name| name.starts_with(FC_WORKDIR_DIR_PREFIX) && name.len() > FC_WORKDIR_DIR_PREFIX.len(),
        |path, _| {
            is_locked_orphan_dir_live(path)
                || is_path_referenced_by_live_firecracker(path, &live_fc_paths)
        },
    );
    let (orphan_jailer, active_jailer) = classify_matching_entries(
        jailer_fc_dir,
        |_| true,
        |_, name| live_jail_ids.contains(name),
    );
    let (orphan_cg, active_cg) = classify_matching_entries(
        cgroup_root,
        |name| {
            name.starts_with(STRATABOX_CGROUP_PREFIX) && name.len() > STRATABOX_CGROUP_PREFIX.len()
        },
        |path, _| is_stratabox_cgroup_live_in(path, cgroup_lock_dir),
    );

    let orphan_total = orphan_ext4 + orphan_fncall + orphan_fc_workdir + orphan_jailer + orphan_cg;
    let active_total = active_ext4 + active_fncall + active_fc_workdir + active_jailer + active_cg;

    if orphan_total == 0 {
        let msg = if active_total == 0 {
            "0 orphan host entries (storage-ext4=0, fncall-pool=0, fc-workdir=0, jailer=0, cgroups=0)"
                .to_string()
        } else {
            format!(
                "0 orphans ({active_total} active live cluster entries ignored: storage-ext4={active_ext4}, fncall-pool={active_fncall}, fc-workdir={active_fc_workdir}, jailer={active_jailer}, cgroups={active_cg})"
            )
        };
        (CheckStatus::Pass, msg, None)
    } else {
        let mut msg = format!(
            "found {orphan_total} orphan host entries (storage-ext4={orphan_ext4}, fncall-pool={orphan_fncall}, fc-workdir={orphan_fc_workdir}, jailer={orphan_jailer}, cgroups={orphan_cg})"
        );
        if active_total > 0 {
            msg.push_str(&format!("; {active_total} active live entries ignored"));
        }
        (
            CheckStatus::Warn,
            msg,
            Some("make clean-orphans".to_string()),
        )
    }
}

fn classify_matching_entries<P, L>(dir: &Path, pred: P, is_live: L) -> (usize, usize)
where
    P: Fn(&str) -> bool,
    L: Fn(&Path, &str) -> bool,
{
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut orphans = 0usize;
    let mut active = 0usize;
    for ent in rd.flatten() {
        let name_os = ent.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !pred(name) {
            continue;
        }
        let path = ent.path();
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_dir()) {
            continue;
        }
        if is_live(&path, name) {
            active += 1;
        } else {
            orphans += 1;
        }
    }
    (orphans, active)
}

fn collect_live_firecracker_proc_info() -> (BTreeSet<String>, Vec<PathBuf>) {
    let mut live_jail_ids = BTreeSet::new();
    let mut live_fc_paths = Vec::new();
    let Ok(proc_rd) = fs::read_dir("/proc") else {
        return (live_jail_ids, live_fc_paths);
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
        let (jail_ids, paths) = parse_firecracker_cmdline_refs(&cmdline);
        live_jail_ids.extend(jail_ids);
        live_fc_paths.extend(paths);
    }
    (live_jail_ids, live_fc_paths)
}

pub(super) fn parse_firecracker_cmdline_refs(cmdline: &[u8]) -> (Vec<String>, Vec<PathBuf>) {
    let args: Vec<&[u8]> = cmdline
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .collect();
    let Some(first) = args.first() else {
        return (Vec::new(), Vec::new());
    };
    let arg0 = String::from_utf8_lossy(first);
    let bin = Path::new(arg0.as_ref())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(arg0.as_ref());
    let is_firecracker = bin == "firecracker" || bin.starts_with("firecracker-");
    let is_jailer = bin == "jailer" || bin.starts_with("jailer-");
    if !is_firecracker && !is_jailer {
        return (Vec::new(), Vec::new());
    }

    let mut jail_ids = Vec::new();
    let mut fc_paths = Vec::new();
    for pair in args.windows(2) {
        if pair[0] == b"--id" {
            jail_ids.push(String::from_utf8_lossy(pair[1]).into_owned());
        }
    }
    for arg in &args[1..] {
        let s = String::from_utf8_lossy(arg);
        if let Some(id) = s.strip_prefix("--id=") {
            if !id.is_empty() {
                jail_ids.push(id.to_string());
            }
        }
        if is_firecracker {
            let candidate = if s.starts_with('/') {
                Some(s.as_ref())
            } else {
                s.split_once('=')
                    .map(|(_, v)| v)
                    .filter(|v| v.starts_with('/'))
            };
            if let Some(path_str) = candidate {
                fc_paths.push(PathBuf::from(path_str));
            }
        }
    }
    (jail_ids, fc_paths)
}

pub(super) fn is_path_referenced_by_live_firecracker(
    dir: &Path,
    live_fc_paths: &[PathBuf],
) -> bool {
    if live_fc_paths.is_empty() || dir.as_os_str().is_empty() || dir == Path::new("/") {
        return false;
    }
    let mut prefixes = vec![dir.to_path_buf()];
    if let Ok(canon) = fs::canonicalize(dir) {
        if canon != Path::new("/") && !prefixes.iter().any(|p| p == &canon) {
            prefixes.push(canon);
        }
    }
    live_fc_paths.iter().any(|p| {
        if prefixes.iter().any(|pref| p.starts_with(pref)) {
            return true;
        }
        if let Some(parent) = p.parent() {
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                return prefixes.iter().any(|pref| canon_parent.starts_with(pref));
            }
        }
        false
    })
}
