//! Unified `/proc/self/mountinfo`, `/proc/mounts`, and `/sys/block/loop*` parser shared across
//! `erofs`, `orphan_gc`, and `quota`.

use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

/// Parsed mount record from `/proc/self/mountinfo` or `/proc/mounts`.
#[derive(Debug, Clone)]
pub(crate) struct MountInfoRecord {
    pub(crate) mount_id: u64,
    pub(crate) dev_major: u64,
    pub(crate) dev_minor: u64,
    pub(crate) mount_root: PathBuf,
    pub(crate) mount_point: PathBuf,
    pub(crate) fstype: String,
    pub(crate) mount_source: String,
    pub(crate) super_options: String,
}

/// Unescape octal sequences (`\040`, `\011`, `\012`, `\134`) in Linux mountinfo/mounts fields.
pub(crate) fn unescape_mount_path(escaped: &str) -> String {
    let bytes = escaped.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse a single line of `/proc/self/mountinfo`.
pub(crate) fn parse_mountinfo_line(line: &str) -> Option<MountInfoRecord> {
    let (lhs, rhs) = line.split_once(" - ")?;
    let lhs_parts: Vec<&str> = lhs.split_whitespace().collect();
    if lhs_parts.len() < 5 {
        return None;
    }
    let mount_id = lhs_parts[0].parse::<u64>().unwrap_or(0);
    let (dev_major, dev_minor) = lhs_parts[2]
        .split_once(':')
        .map(|(mj, mn)| {
            (
                mj.parse::<u64>().unwrap_or(0),
                mn.parse::<u64>().unwrap_or(0),
            )
        })
        .unwrap_or((0, 0));
    let mount_root = PathBuf::from(unescape_mount_path(lhs_parts[3]));
    let mount_point = PathBuf::from(unescape_mount_path(lhs_parts[4]));

    let rhs_parts: Vec<&str> = rhs.split_whitespace().collect();
    let fstype = rhs_parts.first().copied().unwrap_or("").to_string();
    let mount_source = rhs_parts
        .get(1)
        .map(|s| unescape_mount_path(s))
        .unwrap_or_default();
    let super_options = rhs_parts.get(2).copied().unwrap_or("").to_string();

    Some(MountInfoRecord {
        mount_id,
        dev_major,
        dev_minor,
        mount_root,
        mount_point,
        fstype,
        mount_source,
        super_options,
    })
}

/// Parse a single line of `/proc/mounts` (`source mountpoint fstype options ...`).
pub(crate) fn parse_proc_mounts_line(idx: usize, line: &str) -> Option<MountInfoRecord> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        return None;
    }
    let mount_source = unescape_mount_path(parts[0]);
    let mount_point = PathBuf::from(unescape_mount_path(parts[1]));
    let fstype = parts[2].to_string();
    let super_options = parts.get(3).copied().unwrap_or("").to_string();

    Some(MountInfoRecord {
        mount_id: idx as u64,
        dev_major: 0,
        dev_minor: 0,
        mount_root: PathBuf::from("/"),
        mount_point,
        fstype,
        mount_source,
        super_options,
    })
}

/// Read all active mounts from `/proc/self/mountinfo` (with `/proc/mounts` fallback).
pub(crate) fn read_system_mounts() -> io::Result<Vec<MountInfoRecord>> {
    match fs::read_to_string("/proc/self/mountinfo") {
        Ok(content) => Ok(content.lines().filter_map(parse_mountinfo_line).collect()),
        Err(mountinfo_err) => match fs::read_to_string("/proc/mounts") {
            Ok(content) => Ok(content
                .lines()
                .enumerate()
                .filter_map(|(i, l)| parse_proc_mounts_line(i, l))
                .collect()),
            Err(_) => Err(mountinfo_err),
        },
    }
}

pub(crate) fn build_path_prefixes(dir: &Path) -> Vec<PathBuf> {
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

/// Check `/proc/self/mountinfo` (falling back to `/proc/mounts`) and active `/dev/loop*` backing
/// files in `/sys/block` to verify nothing references `dir`.
///
/// Fails closed (returns `Err`) if neither `/proc/self/mountinfo` nor `/proc/mounts` can be read.
pub(crate) fn path_has_active_mounts_or_loops(dir: &Path) -> io::Result<bool> {
    let prefixes = build_path_prefixes(dir);
    if prefixes.is_empty() {
        return Ok(true);
    }

    match fs::read_to_string("/proc/self/mountinfo") {
        Ok(content) => {
            if mountinfo_has_active_mount_under(&prefixes, &content) {
                return Ok(true);
            }
        }
        Err(mountinfo_err) => match fs::read_to_string("/proc/mounts") {
            Ok(content) => {
                if proc_mounts_has_active_mount_under(&prefixes, &content) {
                    return Ok(true);
                }
            }
            Err(_) => return Err(mountinfo_err),
        },
    }

    Ok(has_active_loop_backing_under(&prefixes))
}

/// Parse Linux `/proc/self/mountinfo` text and return `true` if any mount entry's mountpoint,
/// non-root bind root, mount source, or overlayfs/erofs path option (`device=`, `lowerdir=`,
/// `upperdir=`, `workdir=`) lies at or under any path in `prefixes`.
pub(crate) fn mountinfo_has_active_mount_under(prefixes: &[PathBuf], mountinfo: &str) -> bool {
    for rec in mountinfo.lines().filter_map(parse_mountinfo_line) {
        if record_references_prefixes(&rec, prefixes) {
            return true;
        }
    }
    false
}

/// Fallback parser for `/proc/mounts` lines (`source mountpoint fstype options ...`).
pub(crate) fn proc_mounts_has_active_mount_under(prefixes: &[PathBuf], mounts: &str) -> bool {
    for (idx, line) in mounts.lines().enumerate() {
        if let Some(rec) = parse_proc_mounts_line(idx, line) {
            if record_references_prefixes(&rec, prefixes) {
                return true;
            }
        }
    }
    false
}

fn record_references_prefixes(rec: &MountInfoRecord, prefixes: &[PathBuf]) -> bool {
    if prefixes.iter().any(|p| rec.mount_point.starts_with(p)) {
        return true;
    }
    if rec.mount_root != Path::new("/") && prefixes.iter().any(|p| rec.mount_root.starts_with(p)) {
        return true;
    }
    if !rec.mount_source.is_empty() {
        let src_path = Path::new(&rec.mount_source);
        if prefixes.iter().any(|p| src_path.starts_with(p)) {
            return true;
        }
    }
    !rec.super_options.is_empty() && mount_options_reference_prefix(&rec.super_options, prefixes)
}

fn mount_options_reference_prefix(raw_opts: &str, prefixes: &[PathBuf]) -> bool {
    let unescaped = unescape_mount_path(raw_opts);
    for opt in split_unescaped(&unescaped, ',') {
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
            for lower in split_unescaped(lowers, ':') {
                let p = Path::new(&lower);
                if prefixes.iter().any(|pref| p.starts_with(pref)) {
                    return true;
                }
            }
        }
    }
    false
}

fn split_unescaped(input: &str, delim: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                cur.push(next);
            } else {
                cur.push('\\');
            }
        } else if ch == delim {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

fn has_active_loop_backing_under(prefixes: &[PathBuf]) -> bool {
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
