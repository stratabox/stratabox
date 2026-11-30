//! Python stdlib, shared library deduplication, and multiarch path mapping for `base:default` staging.

use anyhow::Result;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use stratabox_proto::elf::HostArch;

pub(super) fn copy_python_stdlib(
    src_dir: &Path,
    dst_dir: &Path,
    ldd_roots: &mut Vec<PathBuf>,
) -> Result<()> {
    fs::create_dir_all(dst_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            "__pycache__"
                | "test"
                | "tests"
                | "idlelib"
                | "tkinter"
                | "turtledemo"
                | "pydoc_data"
                | "ensurepip"
                | "venv"
                | "dist-packages"
        ) || name_str.starts_with("config-")
        {
            continue;
        }

        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&src_path)?;
            if !target.is_absolute() {
                let _ = symlink(target, &dst_path);
            } else if src_path.is_file() {
                fs::copy(&src_path, &dst_path)?;
            }
        } else if meta.is_dir() {
            copy_python_stdlib(&src_path, &dst_path, ldd_roots)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path)?;
            if name_str.ends_with(".so") || name_str.contains(".so.") {
                fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o755))?;
                ldd_roots.push(src_path);
            }
        }
    }
    Ok(())
}

pub(super) fn stage_shared_lib(
    lib_path: &Path,
    stage_dir: &Path,
    copied_canon: &mut HashMap<PathBuf, PathBuf>,
) -> Result<()> {
    let canon = fs::canonicalize(lib_path).unwrap_or_else(|_| lib_path.to_path_buf());
    let rel = map_host_lib_to_stage_rel(lib_path);
    let dst = stage_dir.join(&rel);
    if dst.exists() {
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    if let Some(existing_rel) = copied_canon.get(&canon) {
        if existing_rel.parent() == rel.parent() {
            if let Some(target_name) = existing_rel.file_name() {
                symlink(target_name, &dst)?;
                return Ok(());
            }
        }
    }

    fs::copy(&canon, &dst)?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
    copied_canon.insert(canon, rel);
    Ok(())
}

pub(crate) fn extra_shared_libs_for_arch(arch: HostArch) -> &'static [&'static str] {
    match arch {
        HostArch::X86_64 => &[
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/lib/x86_64-linux-gnu/libm.so.6",
            "/usr/lib/x86_64-linux-gnu/libdl.so.2",
            "/usr/lib/x86_64-linux-gnu/libpthread.so.0",
            "/usr/lib/x86_64-linux-gnu/librt.so.1",
            "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1",
            "/usr/lib/x86_64-linux-gnu/libffi.so.8",
            "/usr/lib/x86_64-linux-gnu/libz.so.1",
            "/usr/lib/x86_64-linux-gnu/libssl.so.3",
            "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
            "/lib64/ld-linux-x86-64.so.2",
        ],
        HostArch::Aarch64 => &[
            "/usr/lib/aarch64-linux-gnu/libc.so.6",
            "/usr/lib/aarch64-linux-gnu/libm.so.6",
            "/usr/lib/aarch64-linux-gnu/libdl.so.2",
            "/usr/lib/aarch64-linux-gnu/libpthread.so.0",
            "/usr/lib/aarch64-linux-gnu/librt.so.1",
            "/usr/lib/aarch64-linux-gnu/libgcc_s.so.1",
            "/usr/lib/aarch64-linux-gnu/libffi.so.8",
            "/usr/lib/aarch64-linux-gnu/libz.so.1",
            "/usr/lib/aarch64-linux-gnu/libssl.so.3",
            "/usr/lib/aarch64-linux-gnu/libcrypto.so.3",
            "/usr/lib/aarch64-linux-gnu/libsqlite3.so.0",
            "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
            "/lib/ld-linux-aarch64.so.1",
        ],
    }
}

pub(crate) fn map_host_lib_to_stage_rel(lib_path: &Path) -> PathBuf {
    let raw = lib_path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix("/lib/x86_64-linux-gnu/") {
        return PathBuf::from("usr/lib/x86_64-linux-gnu").join(rest);
    }
    if let Some(rest) = raw.strip_prefix("/lib/aarch64-linux-gnu/") {
        return PathBuf::from("usr/lib/aarch64-linux-gnu").join(rest);
    }
    if raw == "/lib/ld-linux-aarch64.so.1" || raw == "/usr/lib/ld-linux-aarch64.so.1" {
        return PathBuf::from("lib/ld-linux-aarch64.so.1");
    }
    if raw.starts_with("/lib64/") || raw.starts_with("/usr/lib64/") {
        if let Some(fname) = lib_path.file_name() {
            return PathBuf::from("lib64").join(fname);
        }
    }
    PathBuf::from(raw.trim_start_matches('/'))
}
