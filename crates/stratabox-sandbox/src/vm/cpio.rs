//! Pure-Rust SVR4 `newc` (`070701`) CPIO archive builder, `ldd` shared-library resolver,
//! symbol stripping for large debug binaries, and `zstd` stream compression.

use crate::common::proc_fs::TempFileGuard;
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use stratabox_proto::error::{ApiError, ApiResult};

/// Pure-Rust SVR4 `newc` (`070701`) cpio archive builder packing `/init`, `/bin/busybox`,
/// `/bin/bash`, `/.stratabox/bin/stratabox-agent`, shared libraries (`LC_ALL=C ldd`), and `.ko` modules.
pub struct CpioInitramfsBuilder {
    buf: Vec<u8>,
    next_ino: u32,
    added_dirs: BTreeSet<String>,
    added_files: BTreeSet<String>,
}

impl Default for CpioInitramfsBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl CpioInitramfsBuilder {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(8 * 1024 * 1024),
            next_ino: 300_000,
            added_dirs: BTreeSet::new(),
            added_files: BTreeSet::new(),
        }
    }

    fn normalize_rel(guest_path: &str) -> String {
        guest_path.trim_matches('/').to_string()
    }

    /// Ensure all ancestor directories of `rel` exist in the cpio stream.
    pub fn add_dir_all(&mut self, guest_dir: &str, mode: u32) {
        let rel = Self::normalize_rel(guest_dir);
        if rel.is_empty() {
            return;
        }
        let mut cur = String::new();
        for part in rel.split('/') {
            if part.is_empty() {
                continue;
            }
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(part);
            if self.added_dirs.insert(cur.clone()) {
                let dir_mode = libc::S_IFDIR | (mode & 0o7777);
                self.write_raw_entry(&cur, dir_mode, 2, &[]);
            }
        }
    }

    /// Add a regular file at `guest_path` with `mode` (e.g. `0o755` or `0o644`).
    pub fn add_file(&mut self, guest_path: &str, mode: u32, data: &[u8]) {
        let rel = Self::normalize_rel(guest_path);
        if rel.is_empty() || !self.added_files.insert(rel.clone()) {
            return;
        }
        if let Some((parent, _)) = rel.rsplit_once('/') {
            self.add_dir_all(parent, 0o755);
        }
        let reg_mode = libc::S_IFREG | (mode & 0o7777);
        self.write_raw_entry(&rel, reg_mode, 1, data);
    }

    /// Add a symbolic link `guest_path -> target`.
    pub fn add_symlink(&mut self, guest_path: &str, target: &str) {
        let rel = Self::normalize_rel(guest_path);
        if rel.is_empty() || !self.added_files.insert(rel.clone()) {
            return;
        }
        if let Some((parent, _)) = rel.rsplit_once('/') {
            self.add_dir_all(parent, 0o755);
        }
        let lnk_mode = libc::S_IFLNK | 0o777;
        self.write_raw_entry(&rel, lnk_mode, 1, target.as_bytes());
    }

    /// Add a host binary at `guest_path` (auto-stripping debug symbols via `/usr/bin/strip -s`
    /// when `> 16 MiB`) and automatically pack all its shared libraries via `LC_ALL=C ldd`.
    pub fn add_binary_with_ldd(&mut self, host_bin: &Path, guest_path: &str) -> ApiResult<()> {
        let bytes = read_binary_stripped_if_large(host_bin)?;
        self.add_file(guest_path, 0o755, &bytes);

        for lib_path in resolve_ldd_dependencies(host_bin) {
            if let Ok(lib_bytes) = fs::read(&lib_path) {
                let guest_lib = lib_path.to_string_lossy();
                self.add_file(&guest_lib, 0o755, &lib_bytes);
            }
        }
        Ok(())
    }

    /// Finalize with `TRAILER!!!` and pad to 512-byte block boundary.
    pub fn finish(mut self) -> Vec<u8> {
        self.write_raw_entry("TRAILER!!!", 0, 1, &[]);
        let rem = self.buf.len() % 512;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (512 - rem), 0);
        }
        self.buf
    }

    fn write_raw_entry(&mut self, name: &str, mode: u32, nlink: u32, data: &[u8]) {
        let ino = if name == "TRAILER!!!" {
            0
        } else {
            let v = self.next_ino;
            self.next_ino += 1;
            v
        };
        let namesize = name.len() + 1;
        let filesize = data.len();

        let header = format!(
            "070701\
             {ino:08X}\
             {mode:08X}\
             {uid:08X}\
             {gid:08X}\
             {nlink:08X}\
             {mtime:08X}\
             {filesize:08X}\
             {devmajor:08X}\
             {devminor:08X}\
             {rdevmajor:08X}\
             {rdevminor:08X}\
             {namesize:08X}\
             {check:08X}",
            ino = ino,
            mode = mode,
            uid = 0,
            gid = 0,
            nlink = nlink,
            mtime = 1,
            filesize = filesize,
            devmajor = 0,
            devminor = 0,
            rdevmajor = 0,
            rdevminor = 0,
            namesize = namesize,
            check = 0,
        );
        debug_assert_eq!(header.len(), 110);

        self.buf.extend_from_slice(header.as_bytes());
        self.buf.extend_from_slice(name.as_bytes());
        self.buf.push(0);
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }

        self.buf.extend_from_slice(data);
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }
}

/// Parse `LC_ALL=C ldd <binary>` output into absolute host shared-library paths.
pub fn resolve_ldd_dependencies(bin: &Path) -> Vec<PathBuf> {
    let Ok(out) = StdCommand::new("ldd")
        .env("LC_ALL", "C")
        .arg(bin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut libs = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((_, rhs)) = trimmed.split_once("=>") {
            let candidate = rhs.split_whitespace().next().unwrap_or("");
            if candidate.starts_with('/') && Path::new(candidate).exists() {
                libs.insert(PathBuf::from(candidate));
            }
        } else {
            let candidate = trimmed.split_whitespace().next().unwrap_or("");
            if candidate.starts_with('/') && Path::new(candidate).exists() {
                libs.insert(PathBuf::from(candidate));
            }
        }
    }
    libs.into_iter().collect()
}

fn read_binary_stripped_if_large(host_bin: &Path) -> ApiResult<Vec<u8>> {
    let len = fs::metadata(host_bin)
        .map_err(|e| {
            ApiError::internal(format!(
                "failed statting binary {} for VM initramfs: {e}",
                host_bin.display()
            ))
        })?
        .len();

    if len > 16 * 1024 * 1024 && Path::new("/usr/bin/strip").is_file() {
        if let Ok(tmp) = TempFileGuard::create("strip") {
            let status = StdCommand::new("/usr/bin/strip")
                .args(["-s", "-o"])
                .arg(tmp.path())
                .arg(host_bin)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if status.is_ok_and(|s| s.success()) {
                if let Ok(stripped) = fs::read(tmp.path()) {
                    if !stripped.is_empty() {
                        return Ok(stripped);
                    }
                }
            }
        }
    }

    fs::read(host_bin).map_err(|e| {
        ApiError::internal(format!(
            "failed reading binary {} for VM initramfs: {e}",
            host_bin.display()
        ))
    })
}

pub(crate) fn compress_cpio_zstd(cpio_bytes: &[u8]) -> Option<Vec<u8>> {
    let mut child = StdCommand::new("zstd")
        .args(["-1", "-q", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdin = child.stdin.take()?;
    let mut stdout = child.stdout.take()?;

    let compressed = std::thread::scope(|s| {
        let reader = s.spawn(move || {
            let mut buf = Vec::with_capacity(cpio_bytes.len() / 3);
            stdout.read_to_end(&mut buf).ok().map(|_| buf)
        });
        let write_ok = stdin.write_all(cpio_bytes).is_ok();
        drop(stdin);
        let out_buf = reader.join().ok().flatten()?;
        write_ok.then_some(out_buf)
    })?;

    let status = child.wait().ok()?;
    if status.success() && !compressed.is_empty() {
        Some(compressed)
    } else {
        None
    }
}
