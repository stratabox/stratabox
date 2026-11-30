//! Shared test utilities for `stratabox-sandbox` integration test binaries.
#![allow(dead_code, unused_imports)]

pub mod harness;
pub mod jailer_helpers;

pub use harness::*;

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Locate the compiled `responder_bin` executable built alongside integration tests
/// across `target/<profile>/deps/` and Cargo `build/stratabox-sandbox/*/out/` layouts.
pub fn locate_test_responder_bin() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let mut search_dirs = Vec::new();
    if let Some(p1) = exe.parent() {
        search_dirs.push(p1.to_path_buf());
        if let Some(crate_build_dir) = p1.parent().and_then(|p| p.parent()) {
            if let Ok(rd) = fs::read_dir(crate_build_dir) {
                for ent in rd.flatten() {
                    let out_sub = ent.path().join("out");
                    if out_sub.is_dir() {
                        search_dirs.push(out_sub);
                    }
                }
            }
        }
        if let Some(deps) = p1.parent().map(|p| p.join("deps")) {
            if deps.is_dir() {
                search_dirs.push(deps);
            }
        }
    }

    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for dir in search_dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("responder_bin") || p.extension().is_some() {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                    let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                    if best.as_ref().is_none_or(|(t, _)| mtime > *t) {
                        best = Some((mtime, p));
                    }
                }
            }
        }
    }
    best.map(|(_, p)| p)
        .expect("compiled responder_bin executable not found")
}

/// Prefer `/var/tmp` when writable and traversable for persistent disk-backed ext4 and DAX tests,
/// falling back to `std::env::temp_dir()` when `/var/tmp` is mounted read-only (`EROFS`).
pub fn writable_var_tmp_or_temp_dir() -> PathBuf {
    let ok = unsafe { libc::access(c"/var/tmp".as_ptr(), libc::W_OK | libc::X_OK) == 0 };
    if ok {
        PathBuf::from("/var/tmp")
    } else {
        std::env::temp_dir()
    }
}

fn is_writable_non_tmpfs_dir(dir: &Path) -> bool {
    let Ok(cpath) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe {
        if libc::access(cpath.as_ptr(), libc::W_OK | libc::X_OK) != 0 {
            return false;
        }
        let mut st: libc::statfs = std::mem::zeroed();
        if libc::statfs(cpath.as_ptr(), &mut st) != 0 {
            return false;
        }
        st.f_type != libc::TMPFS_MAGIC
    }
}

/// Prefer a writable non-tmpfs directory so `POSIX_FADV_DONTNEED` page-cache eviction tests
/// do not land on swapless `tmpfs` `/tmp` when `/var/tmp` is read-only.
pub fn writable_non_tmpfs_dir() -> PathBuf {
    let mut candidates = vec![PathBuf::from("/var/tmp")];
    if let Some(target_tmp) = option_env!("CARGO_TARGET_TMPDIR") {
        candidates.push(PathBuf::from(target_tmp));
    }
    if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR") {
        candidates.push(PathBuf::from(target_dir));
    }
    if let Some(ws_target) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|ws| ws.join("target"))
    {
        let _ = fs::create_dir_all(&ws_target);
        candidates.push(ws_target);
    }
    candidates.push(std::env::temp_dir());

    for cand in candidates {
        if cand.is_dir() && is_writable_non_tmpfs_dir(&cand) {
            return cand;
        }
    }
    writable_var_tmp_or_temp_dir()
}

/// Probe whether the current process can `chown` files to `(uid, gid)`.
/// Returns `false` when unprivileged (`EPERM`) or inside single-UID user namespaces (`EINVAL`).
pub fn can_chown_to_uid_gid(uid: u32, gid: u32) -> bool {
    let probe = std::env::temp_dir().join(format!(".sbx-chown-probe-{}", Uuid::new_v4().simple()));
    if OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .is_err()
    {
        return false;
    }
    let ok = CString::new(probe.as_os_str().as_bytes())
        .ok()
        .is_some_and(|cpath| unsafe { libc::chown(cpath.as_ptr(), uid, gid) == 0 });
    let _ = fs::remove_file(&probe);
    ok
}
