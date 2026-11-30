//! `/proc/self/mountinfo` and `/sys/block/loop*` active mount safety checks for `work_dir` self-healing.

use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

fn build_mount_check_prefixes(dir: &Path) -> Vec<PathBuf> {
    let mut prefixes = Vec::new();
    if !dir.as_os_str().is_empty() && dir != Path::new("/") {
        prefixes.push(dir.to_path_buf());
    }
    if let Ok(canon) = fs::canonicalize(dir) {
        if canon != Path::new("/") && !prefixes.iter().any(|p| p == &canon) {
            prefixes.push(canon);
        }
    }
    prefixes
}

pub(super) fn path_has_active_mounts_or_loops(dir: &Path) -> io::Result<bool> {
    let prefixes = build_mount_check_prefixes(dir);
    if prefixes.is_empty() {
        return Ok(true);
    }

    match fs::read_to_string("/proc/self/mountinfo") {
        Ok(content) => {
            if mountinfo_references_prefix(&prefixes, &content) {
                return Ok(true);
            }
        }
        Err(mountinfo_err) => match fs::read_to_string("/proc/mounts") {
            Ok(content) => {
                if proc_mounts_references_prefix(&prefixes, &content) {
                    return Ok(true);
                }
            }
            Err(_) => return Err(mountinfo_err),
        },
    }

    Ok(has_loop_backing_under(&prefixes))
}

fn mountinfo_references_prefix(prefixes: &[PathBuf], mountinfo: &str) -> bool {
    for line in mountinfo.lines() {
        let Some((lhs, rhs)) = line.split_once(" - ") else {
            continue;
        };
        let lhs_parts: Vec<&str> = lhs.split_whitespace().collect();
        if lhs_parts.len() < 5 {
            continue;
        }
        let mount_root = PathBuf::from(unescape_proc_mount_path(lhs_parts[3]));
        let mount_point = PathBuf::from(unescape_proc_mount_path(lhs_parts[4]));
        if prefixes.iter().any(|p| mount_point.starts_with(p)) {
            return true;
        }
        if mount_root != Path::new("/") && prefixes.iter().any(|p| mount_root.starts_with(p)) {
            return true;
        }
        let rhs_parts: Vec<&str> = rhs.split_whitespace().collect();
        if rhs_parts.len() >= 2 {
            let mount_source = PathBuf::from(unescape_proc_mount_path(rhs_parts[1]));
            if prefixes.iter().any(|p| mount_source.starts_with(p)) {
                return true;
            }
        }
        if rhs_parts.len() >= 3 && mount_opts_reference_prefix(rhs_parts[2], prefixes) {
            return true;
        }
    }
    false
}

fn proc_mounts_references_prefix(prefixes: &[PathBuf], mounts: &str) -> bool {
    for line in mounts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let mount_source = PathBuf::from(unescape_proc_mount_path(parts[0]));
        let mount_point = PathBuf::from(unescape_proc_mount_path(parts[1]));
        if prefixes
            .iter()
            .any(|p| mount_point.starts_with(p) || mount_source.starts_with(p))
        {
            return true;
        }
        if parts.len() >= 4 && mount_opts_reference_prefix(parts[3], prefixes) {
            return true;
        }
    }
    false
}

fn mount_opts_reference_prefix(raw_opts: &str, prefixes: &[PathBuf]) -> bool {
    let unescaped = unescape_proc_mount_path(raw_opts);
    for opt in unescaped.split(',') {
        if let Some(val) = opt
            .strip_prefix("device=")
            .or_else(|| opt.strip_prefix("upperdir="))
            .or_else(|| opt.strip_prefix("workdir="))
        {
            let p = Path::new(val);
            if prefixes.iter().any(|pref| p.starts_with(pref)) {
                return true;
            }
        } else if let Some(lowers) = opt.strip_prefix("lowerdir=") {
            for lower in lowers.split(':') {
                let p = Path::new(lower);
                if prefixes.iter().any(|pref| p.starts_with(pref)) {
                    return true;
                }
            }
        }
    }
    false
}

fn unescape_proc_mount_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let (a, b, c) = (bytes[i + 1], bytes[i + 2], bytes[i + 3]);
            if (b'0'..=b'3').contains(&a)
                && (b'0'..=b'7').contains(&b)
                && (b'0'..=b'7').contains(&c)
            {
                let val = ((a - b'0') << 6) | ((b - b'0') << 3) | (c - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn has_loop_backing_under(prefixes: &[PathBuf]) -> bool {
    let Ok(rd) = fs::read_dir("/sys/block") else {
        return false;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        if !name.as_bytes().starts_with(b"loop") {
            continue;
        }
        let backing_path = ent.path().join("loop/backing_file");
        if let Ok(raw) = fs::read_to_string(&backing_path) {
            let trimmed = raw.trim();
            let cleaned = trimmed.strip_suffix(" (deleted)").unwrap_or(trimmed);
            let bp = Path::new(cleaned);
            if prefixes.iter().any(|p| bp.starts_with(p)) {
                return true;
            }
        }
    }
    false
}
