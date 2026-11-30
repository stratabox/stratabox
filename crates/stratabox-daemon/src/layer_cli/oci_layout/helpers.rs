//! Archive extension detection, path sanitization, and rootfs skeleton helpers for OCI layout staging.

use anyhow::{bail, Context, Result};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

pub(super) fn resolve_oci_blob_path(layout_dir: &Path, digest: &str) -> Result<PathBuf> {
    let (alg, hex) = digest.split_once(':').with_context(|| {
        format!("invalid OCI content digest '{digest}'; expected '<alg>:<hex>'")
    })?;
    if alg.is_empty()
        || hex.is_empty()
        || !alg.chars().all(|c| c.is_ascii_alphanumeric())
        || !hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        bail!("unsafe or malformed OCI blob digest '{digest}'");
    }
    let p = layout_dir.join("blobs").join(alg).join(hex);
    if !p.is_file() {
        bail!(
            "OCI blob for digest '{digest}' not found at {}",
            p.display()
        );
    }
    Ok(p)
}

pub(crate) fn sanitize_archive_rel_path(raw: &str) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir | Component::Prefix(_) => {
                bail!("path traversal rejected in archive member path '{raw}'")
            }
        }
    }
    if out.as_os_str().is_empty() {
        bail!("empty archive member path");
    }
    Ok(out)
}

pub(crate) fn detect_archive_extension(blob_path: &Path, media_type: &str) -> Result<&'static str> {
    let mut file = File::open(blob_path)
        .with_context(|| format!("failed opening archive blob {}", blob_path.display()))?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic).unwrap_or(0);
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        return Ok("tar.gz");
    }
    if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        return Ok("tar.zst");
    }

    let mt = media_type.to_ascii_lowercase();
    if mt.ends_with("+gzip") || mt.ends_with(".gzip") {
        return Ok("tar.gz");
    }
    if mt.ends_with("+zstd") || mt.ends_with(".zstd") {
        return Ok("tar.zst");
    }

    let name = blob_path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        return Ok("tar.gz");
    }
    if name.ends_with(".tar.zst") || name.ends_with(".tzst") {
        return Ok("tar.zst");
    }
    Ok("tar")
}

pub(super) fn ref_matches(candidate: &str, wanted: &str) -> bool {
    candidate == wanted
        || candidate.strip_prefix("docker.io/library/") == Some(wanted)
        || candidate.strip_prefix("library/") == Some(wanted)
        || candidate
            .rsplit_once('/')
            .is_some_and(|(_, tail)| tail == wanted)
}

pub(crate) fn ensure_minimal_rootfs_skeleton(
    stage_dir: &Path,
    working_dir: Option<&str>,
) -> Result<()> {
    for rel in [
        "bin",
        "sbin",
        "usr",
        "usr/bin",
        "usr/sbin",
        "usr/lib",
        "usr/lib64",
        "usr/lib/x86_64-linux-gnu",
        "usr/lib/aarch64-linux-gnu",
        "lib",
        "lib/x86_64-linux-gnu",
        "lib/aarch64-linux-gnu",
        "lib64",
        "etc",
        "root",
        "tmp",
        "var/tmp",
        "workspace",
        "proc",
        "sys",
        "dev",
    ] {
        let p = stage_dir.join(rel);
        if fs::symlink_metadata(&p).is_err() {
            let _ = fs::create_dir_all(&p);
            if matches!(rel, "tmp" | "var/tmp") {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o1777));
            }
        }
    }

    if let Some(wd) = working_dir.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(rel_wd) = sanitize_archive_rel_path(wd) {
            let wd_p = stage_dir.join(rel_wd);
            if fs::symlink_metadata(&wd_p).is_err() {
                let _ = fs::create_dir_all(&wd_p);
            }
        }
    }
    Ok(())
}

pub(crate) fn ensure_dirs_owner_writable(root: &Path) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let mode = meta.permissions().mode();
    if mode & 0o200 == 0 {
        let _ = fs::set_permissions(root, fs::Permissions::from_mode((mode | 0o700) & 0o7777));
    }
    if let Ok(rd) = fs::read_dir(root) {
        for ent in rd.flatten() {
            ensure_dirs_owner_writable(&ent.path());
        }
    }
}

pub(crate) fn ensure_tree_writable_best_effort(root: &Path) {
    ensure_dirs_owner_writable(root);
}
