#![allow(dead_code)]

//! Shared test fixtures and host mount/loop inspection helpers for `stratabox-storage` integration tests.

use std::fs;
use std::path::Path;
use tempfile::TempDir;

pub fn temp_ext4_dir(prefix: &str) -> TempDir {
    let base = stratabox_storage::fs_util::writable_fallback_base_dir();
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(&base)
        .unwrap_or_else(|e| panic!("create tempdir in {}: {e}", base.display()))
}

pub fn find_mountinfo_lines_containing(needle: &str) -> Vec<String> {
    let content = fs::read_to_string("/proc/self/mountinfo").expect("read /proc/self/mountinfo");
    content
        .lines()
        .filter(|l| l.contains(needle))
        .map(ToOwned::to_owned)
        .collect()
}

pub fn find_loop_backing_files_containing(needle: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/block") {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with("loop") {
                let bf = ent.path().join("loop/backing_file");
                if let Ok(s) = fs::read_to_string(&bf) {
                    let trimmed = s.trim();
                    if trimmed.contains(needle) {
                        out.push(format!("{name}:{trimmed}"));
                    }
                }
            }
        }
    }
    out
}

pub fn build_tar_gz(src_dir: &Path, dst_tar_gz: &Path) {
    let f = fs::File::create(dst_tar_gz).expect("create tar.gz");
    let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
    let mut tar = tar::Builder::new(enc);
    tar.follow_symlinks(false);
    tar.append_dir_all(".", src_dir).expect("append_dir_all");
    let enc = tar.into_inner().expect("finish tar");
    enc.finish().expect("finish gzip");
}

pub fn is_quota_exhausted_io_error(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
}
