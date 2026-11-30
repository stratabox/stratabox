//! Runtime process security inspection (`/proc/<pid>/{status,task,root,mountinfo}`) for
//! verifying Firecracker `jailer` privilege drop, Seccomp-BPF filter, and chroot isolation.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};

/// Per-thread Seccomp state parsed from `/proc/<pid>/task/<tid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadSecurityStatus {
    pub tid: u32,
    pub name: String,
    /// Linux `Seccomp:` value (`0` = disabled, `1` = strict, `2` = BPF filter).
    pub seccomp_mode: u32,
    /// Linux `Seccomp_filters:` count.
    pub seccomp_filters: u32,
}

/// Live privilege-drop, seccomp, and chroot/pivot_root isolation snapshot for a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailSecurityStatus {
    pub pid: u32,
    pub real_uid: u32,
    pub effective_uid: u32,
    pub saved_uid: u32,
    pub fs_uid: u32,
    pub real_gid: u32,
    pub effective_gid: u32,
    pub saved_gid: u32,
    pub fs_gid: u32,
    /// `Seccomp:` mode of the process leader (`/proc/<pid>/status`).
    pub seccomp_mode: u32,
    /// Maximum `Seccomp:` mode observed across all threads in `/proc/<pid>/task/*/status`.
    pub max_thread_seccomp_mode: u32,
    /// `true` iff every thread currently running in the process has `Seccomp: 2`.
    pub all_threads_seccomp_filter: bool,
    /// Per-thread seccomp details (`firecracker`, `fc_api`, `fc_vcpu 0`, ...).
    pub threads: Vec<ThreadSecurityStatus>,
    /// Effective capability mask (`CapEff:`), expected `"0000000000000000"` after privilege drop.
    pub cap_eff_hex: String,
    /// Raw symlink target of `/proc/<pid>/root`.
    pub proc_root_link: PathBuf,
    /// Kernel `(st_dev, st_ino)` resolved through `/proc/<pid>/root` (follows the magic symlink).
    pub proc_root_dev_ino: Option<(u64, u64)>,
    /// Mount root field from `/proc/<pid>/mountinfo` for mount point `"/"`.
    pub root_mount_source_path: Option<String>,
    /// `true` iff `/proc/<pid>/ns/mnt` differs from the caller's `/proc/self/ns/mnt`.
    pub isolated_mount_ns: bool,
}

impl JailSecurityStatus {
    /// Returns `true` when all four UIDs and GIDs are non-zero.
    pub fn is_non_root(&self) -> bool {
        self.real_uid != 0
            && self.effective_uid != 0
            && self.saved_uid != 0
            && self.fs_uid != 0
            && self.real_gid != 0
            && self.effective_gid != 0
            && self.saved_gid != 0
            && self.fs_gid != 0
    }

    /// Returns `true` when all four UIDs match `uid` and all four GIDs match `gid`.
    pub fn has_uid_gid(&self, uid: u32, gid: u32) -> bool {
        self.real_uid == uid
            && self.effective_uid == uid
            && self.saved_uid == uid
            && self.fs_uid == uid
            && self.real_gid == gid
            && self.effective_gid == gid
            && self.saved_gid == gid
            && self.fs_gid == gid
    }

    /// Returns `true` when BPF seccomp filter mode (`2`) is active on the process or its threads.
    pub fn has_seccomp_filter(&self) -> bool {
        self.seccomp_mode == 2 || self.max_thread_seccomp_mode == 2
    }

    /// Returns `true` when effective capabilities are completely dropped (`0000000000000000`).
    pub fn has_zero_capabilities(&self) -> bool {
        !self.cap_eff_hex.is_empty() && self.cap_eff_hex.bytes().all(|b| b == b'0')
    }

    /// Verify that `/proc/<pid>/root` is jailed to `expected_root` (handling both Jailer
    /// v1.18.0's `CLONE_NEWNS` + `pivot_root` and classic `chroot(2)`).
    pub fn is_chroot_isolated(&self, expected_root: &Path) -> bool {
        let expected_canon =
            fs::canonicalize(expected_root).unwrap_or_else(|_| expected_root.to_path_buf());

        if let (Ok(exp_meta), Some((proc_dev, proc_ino))) =
            (fs::metadata(&expected_canon), self.proc_root_dev_ino)
        {
            return exp_meta.dev() == proc_dev && exp_meta.ino() == proc_ino;
        }

        if expected_canon != Path::new("/")
            && (self.proc_root_link == expected_canon || self.proc_root_link == expected_root)
        {
            return true;
        }

        if self.isolated_mount_ns {
            if let Some(ref mnt_root) = self.root_mount_source_path {
                if mount_source_matches_expected_root(mnt_root, &expected_canon) {
                    return true;
                }
            }
        }

        false
    }
}

/// Inspect `/proc/<pid>/{status,task/*/status,root,ns/mnt,mountinfo}` to verify privilege drop,
/// Seccomp-BPF filter enforcement, capability stripping, and `pivot_root`/`chroot` isolation.
pub fn inspect_process_jail_security(pid: u32) -> ApiResult<JailSecurityStatus> {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    let status_text = fs::read_to_string(proc_dir.join("status"))
        .map_err(|e| ApiError::internal(format!("failed reading /proc/{pid}/status: {e}")))?;

    let mut uids = [0u32; 4];
    let mut gids = [0u32; 4];
    let mut seccomp_mode = 0u32;
    let mut cap_eff_hex = String::new();

    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            parse_four_u32(rest, &mut uids);
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            parse_four_u32(rest, &mut gids);
        } else if let Some(rest) = line.strip_prefix("Seccomp:") {
            seccomp_mode = rest.trim().parse::<u32>().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("CapEff:") {
            cap_eff_hex = rest.trim().to_string();
        }
    }

    let mut threads = Vec::new();
    if let Ok(entries) = fs::read_dir(proc_dir.join("task")) {
        for entry in entries.flatten() {
            let Some(tid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(t_status) = fs::read_to_string(entry.path().join("status")) else {
                continue;
            };
            let mut t_name = String::new();
            let mut t_seccomp = 0u32;
            let mut t_filters = 0u32;
            for line in t_status.lines() {
                if let Some(rest) = line.strip_prefix("Name:") {
                    t_name = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("Seccomp:") {
                    t_seccomp = rest.trim().parse::<u32>().unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("Seccomp_filters:") {
                    t_filters = rest.trim().parse::<u32>().unwrap_or(0);
                }
            }
            threads.push(ThreadSecurityStatus {
                tid,
                name: t_name,
                seccomp_mode: t_seccomp,
                seccomp_filters: t_filters,
            });
        }
    }
    threads.sort_by_key(|t| t.tid);

    let max_thread_seccomp_mode = threads
        .iter()
        .map(|t| t.seccomp_mode)
        .max()
        .unwrap_or(seccomp_mode)
        .max(seccomp_mode);
    let all_threads_seccomp_filter =
        !threads.is_empty() && threads.iter().all(|t| t.seccomp_mode == 2);

    let root_path = proc_dir.join("root");
    let proc_root_link = fs::read_link(&root_path).unwrap_or_default();
    let proc_root_dev_ino = fs::metadata(&root_path).ok().map(|m| (m.dev(), m.ino()));

    let host_mnt_ns = fs::read_link("/proc/self/ns/mnt").ok();
    let proc_mnt_ns = fs::read_link(proc_dir.join("ns/mnt")).ok();
    let isolated_mount_ns = match (host_mnt_ns, proc_mnt_ns) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    };

    let root_mount_source_path = fs::read_to_string(proc_dir.join("mountinfo"))
        .ok()
        .and_then(|raw| parse_root_mount_source(&raw));

    Ok(JailSecurityStatus {
        pid,
        real_uid: uids[0],
        effective_uid: uids[1],
        saved_uid: uids[2],
        fs_uid: uids[3],
        real_gid: gids[0],
        effective_gid: gids[1],
        saved_gid: gids[2],
        fs_gid: gids[3],
        seccomp_mode,
        max_thread_seccomp_mode,
        all_threads_seccomp_filter,
        threads,
        cap_eff_hex,
        proc_root_link,
        proc_root_dev_ino,
        root_mount_source_path,
        isolated_mount_ns,
    })
}

fn parse_four_u32(raw: &str, out: &mut [u32; 4]) {
    for (i, tok) in raw.split_whitespace().take(4).enumerate() {
        if let Ok(v) = tok.parse::<u32>() {
            out[i] = v;
        }
    }
}

pub(crate) fn parse_root_mount_source(mountinfo: &str) -> Option<String> {
    let mut found = None;
    for line in mountinfo.lines() {
        let mut fields = line.split_whitespace();
        let _id = fields.next()?;
        let _parent = fields.next()?;
        let _dev = fields.next()?;
        let root = fields.next()?;
        let mount_point = fields.next()?;
        if mount_point == "/" {
            found = Some(unescape_mountinfo_path(root));
        }
    }
    found
}

pub(crate) fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|&b| (b'0'..=b'7').contains(&b)) {
                let val = ((oct[0] - b'0') << 6) | ((oct[1] - b'0') << 3) | (oct[2] - b'0');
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

fn mount_source_matches_expected_root(mnt_root: &str, expected_canon: &Path) -> bool {
    if mnt_root.is_empty() || mnt_root == "/" || !mnt_root.starts_with('/') {
        return false;
    }
    let mnt_path = Path::new(mnt_root);
    if mnt_path == expected_canon {
        return true;
    }
    let rel = Path::new(mnt_root.trim_start_matches('/'));
    let normal_components = rel
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    normal_components >= 2 && expected_canon.ends_with(rel)
}

pub(crate) fn collect_mounts_under_from_mountinfo(
    mountinfo: &str,
    prefixes: &[PathBuf],
) -> Vec<PathBuf> {
    let mut matched: Vec<(usize, PathBuf)> = Vec::new();
    for (idx, line) in mountinfo.lines().enumerate() {
        let mut fields = line.split_whitespace();
        let _id = fields.next();
        let _parent = fields.next();
        let _dev = fields.next();
        let _root = fields.next();
        let Some(mp_raw) = fields.next() else {
            continue;
        };
        let mp = PathBuf::from(unescape_mountinfo_path(mp_raw));
        if prefixes.iter().any(|prefix| mp.starts_with(prefix)) {
            matched.push((idx, mp));
        }
    }
    matched.sort_by(|a, b| {
        b.1.components()
            .count()
            .cmp(&a.1.components().count())
            .then_with(|| b.0.cmp(&a.0))
    });
    matched.into_iter().map(|(_, p)| p).collect()
}
