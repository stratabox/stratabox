//! `FullVm` host disk image allowlist validation, disk header / MBR stage-1
//! inspection, and mandatory per-sandbox `qcow2` CoW overlay creation.

use crate::common::proc_fs::TempFileGuard;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::BackendKind;
use stratabox_proto::traits::{MountedRootfs, SandboxSpawnSpec};

/// Host-side environment variable listing colon-separated trusted root directories permitted for
/// `FullVm` disk images (`vm_image` / `STRATABOX_VM_IMAGE` / host-path `base_layer`).
pub const VM_IMAGE_ALLOWLIST_DIRS_ENV: &str = "STRATABOX_VM_IMAGE_ALLOWLIST_DIRS";

/// Parse host-configured `FullVm` trusted image root directories from [`VM_IMAGE_ALLOWLIST_DIRS_ENV`].
pub fn parse_vm_image_allowlist_dirs_from_env() -> Vec<PathBuf> {
    let Ok(raw) = std::env::var(VM_IMAGE_ALLOWLIST_DIRS_ENV) else {
        return Vec::new();
    };
    parse_vm_image_allowlist_dirs_str(&raw)
}

/// Parse a `:`-delimited list of trusted `FullVm` image root directories (ignoring empty entries,
/// relative paths, and `"/"`).
pub fn parse_vm_image_allowlist_dirs_str(raw: &str) -> Vec<PathBuf> {
    raw.split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p != Path::new("/"))
        .collect()
}

fn strip_file_scheme_ascii_ci(s: &str) -> Option<&str> {
    s.as_bytes()
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case(b"file://"))
        .map(|_| &s[7..])
}

/// Validate that a requested `FullVm` disk image path resolves strictly to a regular file inside
/// one of `allowlist_dirs`.
pub fn validate_fullvm_disk_image_path(
    raw: &str,
    allowlist_dirs: &[PathBuf],
) -> ApiResult<PathBuf> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\n')
        || raw.contains('\r')
        || raw.contains(',')
        || raw.contains('=')
    {
        return Err(ApiError::invalid_argument(
            "invalid characters in FullVm disk image path",
        ));
    }

    let clean_str = strip_file_scheme_ascii_ci(raw).unwrap_or(raw);
    if clean_str.is_empty() || clean_str.contains("://") {
        return Err(ApiError::invalid_argument(
            "unsupported URI scheme or empty path for FullVm disk image",
        ));
    }

    let raw_path = Path::new(clean_str);
    if !raw_path.is_absolute() {
        return Err(ApiError::invalid_argument(
            "FullVm disk image path must be an absolute path inside an allowlisted directory",
        ));
    }
    if raw_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ApiError::invalid_argument(
            "path traversal ('..') is not permitted in FullVm disk image path",
        ));
    }

    let mut canon_allowed: Vec<PathBuf> = Vec::new();
    for dir in allowlist_dirs {
        if !dir.is_absolute() || dir == Path::new("/") {
            continue;
        }
        if let Ok(canon_dir) = fs::canonicalize(dir) {
            if canon_dir != Path::new("/") && fs::metadata(&canon_dir).is_ok_and(|m| m.is_dir()) {
                canon_allowed.push(canon_dir);
            }
        }
    }
    if canon_allowed.is_empty() {
        return Err(ApiError::invalid_argument(format!(
            "FullVm host disk image path is forbidden: no allowlisted image directories configured (set {VM_IMAGE_ALLOWLIST_DIRS_ENV})"
        )));
    }

    let canon_target = fs::canonicalize(raw_path).map_err(|_| {
        ApiError::invalid_argument(
            "FullVm disk image path does not exist or is not permitted inside an allowlisted directory",
        )
    })?;

    let canon_str = canon_target.to_string_lossy();
    if canon_str.contains(',')
        || canon_str.contains('=')
        || canon_str.contains('\0')
        || canon_str.contains('\n')
        || canon_str.contains('\r')
    {
        return Err(ApiError::invalid_argument(
            "canonical FullVm disk image path contains forbidden characters",
        ));
    }

    let within_allowlist = canon_allowed
        .iter()
        .any(|dir| canon_target != *dir && canon_target.starts_with(dir));
    if !within_allowlist {
        return Err(ApiError::invalid_argument(
            "FullVm disk image path escapes allowlisted VM image directories",
        ));
    }

    let meta = fs::symlink_metadata(&canon_target)
        .map_err(|_| ApiError::invalid_argument("FullVm disk image path metadata is unreadable"))?;
    if !meta.file_type().is_file() || (meta.mode() & libc::S_IFMT) != libc::S_IFREG {
        return Err(ApiError::invalid_argument(
            "FullVm disk image path must refer to a regular file (device nodes, FIFOs, sockets, and directories are forbidden)",
        ));
    }

    Ok(canon_target)
}

fn extract_explicit_vm_image_env(env: &BTreeMap<String, String>) -> ApiResult<Option<&str>> {
    let mut found: Option<&str> = None;
    for (k, v) in env {
        if k.eq_ignore_ascii_case("vm_image") || k.eq_ignore_ascii_case("stratabox_vm_image") {
            match found {
                None => found = Some(v.as_str()),
                Some(prev) if prev == v.as_str() => {}
                Some(_) => {
                    return Err(ApiError::invalid_argument(
                        "conflicting vm_image environment variable entries",
                    ));
                }
            }
        }
    }
    Ok(found)
}

fn looks_like_host_filesystem_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed == ".."
        || trimmed.contains("/../")
        || trimmed.ends_with("/..")
        || strip_file_scheme_ascii_ci(trimmed).is_some()
        || Path::new(trimmed).exists()
}

/// Detected `FullVm` disk or partition image format and boot mode.
#[derive(Debug, Clone)]
pub struct DetectedVmDiskImage {
    pub source_path: PathBuf,
    pub drive_path: PathBuf,
    pub drive_format: &'static str,
    pub overlay_created: Option<PathBuf>,
    /// `true` when virtual sector 0 contains x86 BIOS MBR stage-1 boot code (`0x55AA` + code in `[0..440]`).
    pub direct_bios_boot: bool,
}

/// Inspect a `raw` or `qcow2` disk/partition image file for `FullVm` boot, reading
/// host-trusted image directories from [`VM_IMAGE_ALLOWLIST_DIRS_ENV`].
pub fn inspect_and_prepare_fullvm_disk(
    spec: &SandboxSpawnSpec,
    rootfs: &MountedRootfs,
) -> ApiResult<Option<DetectedVmDiskImage>> {
    let allowlist_dirs = parse_vm_image_allowlist_dirs_from_env();
    inspect_and_prepare_fullvm_disk_with_allowlist(spec, rootfs, &allowlist_dirs)
}

/// Inspect and prepare a `FullVm` `raw` or `qcow2` disk image against an explicit host-configured
/// `allowlist_dirs` list.
pub fn inspect_and_prepare_fullvm_disk_with_allowlist(
    spec: &SandboxSpawnSpec,
    rootfs: &MountedRootfs,
    allowlist_dirs: &[PathBuf],
) -> ApiResult<Option<DetectedVmDiskImage>> {
    if spec.request.backend != BackendKind::FullVm {
        return Ok(None);
    }

    for k in spec.request.env.keys() {
        let upper = k.to_ascii_uppercase();
        if upper.starts_with("STRATABOX_VM_DISK_") || upper.starts_with("STRATABOX_FORCE_DISK_") {
            tracing::warn!(
                sandbox_id = %spec.sandbox_id,
                env_key = %k,
                "ignoring untrusted tenant FullVm disk control switch (CoW overlay and automatic boot detection are strictly enforced)"
            );
        }
    }

    let explicit_env = extract_explicit_vm_image_env(&spec.request.env)?;
    let (canon_src, is_explicit) = if let Some(raw_str) = explicit_env {
        (
            validate_fullvm_disk_image_path(raw_str, allowlist_dirs)?,
            true,
        )
    } else if rootfs.pmem_layer_files.is_empty() {
        match spec.request.effective_base_layer() {
            Some(base) if looks_like_host_filesystem_path(base) => (
                validate_fullvm_disk_image_path(base, allowlist_dirs)?,
                false,
            ),
            _ => return Ok(None),
        }
    } else {
        return Ok(None);
    };

    let mut hdr = vec![0u8; 2048];
    let n_read = {
        let mut f = fs::File::open(&canon_src).map_err(|e| {
            ApiError::internal(format!(
                "failed opening VM disk {}: {e}",
                canon_src.display()
            ))
        })?;
        f.read(&mut hdr).unwrap_or(0)
    };
    if n_read < 512 {
        if is_explicit {
            return Err(ApiError::invalid_argument(
                "FullVm disk image is smaller than 512 bytes and cannot be a valid disk image",
            ));
        }
        return Ok(None);
    }

    let is_erofs = n_read >= 1028 && hdr[1024..1028] == [0xe2, 0xe1, 0xf5, 0xe0];
    if is_erofs {
        if is_explicit {
            return Err(ApiError::invalid_argument(
                "FullVm vm_image cannot point to an EROFS layer image",
            ));
        }
        return Ok(None);
    }

    let is_qcow2 = hdr[0..4] == *b"QFI\xfb";
    let is_ext4 = n_read >= 1082 && hdr[1080..1082] == [0x53, 0xef];
    let is_gpt = n_read >= 520 && &hdr[512..520] == b"EFI PART";
    let is_mbr = hdr[510] == 0x55 && hdr[511] == 0xaa;

    if !is_qcow2 && !is_ext4 && !is_gpt && !is_mbr {
        if is_explicit {
            return Err(ApiError::invalid_argument(
                "FullVm vm_image does not contain a recognized qcow2, ext4, GPT, or MBR disk header",
            ));
        }
        return Ok(None);
    }

    let src_fmt = if is_qcow2 { "qcow2" } else { "raw" };

    let mut sec0 = [0u8; 512];
    if !is_qcow2 {
        sec0.copy_from_slice(&hdr[0..512]);
    } else if let Ok(tmp) = TempFileGuard::create("qemu-sec0") {
        let st = StdCommand::new("qemu-img")
            .args([
                "dd",
                &format!("if={}", canon_src.display()),
                &format!("of={}", tmp.path().display()),
                "bs=512",
                "count=1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if st.is_ok_and(|s| s.success()) {
            if let Ok(bytes) = fs::read(tmp.path()) {
                if bytes.len() >= 512 {
                    sec0.copy_from_slice(&bytes[0..512]);
                }
            }
        }
    }

    let direct_bios_boot =
        sec0[510] == 0x55 && sec0[511] == 0xaa && sec0[..440].iter().any(|&b| b != 0);

    fs::create_dir_all(&spec.host_runtime_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating VM host_runtime_dir {}: {e}",
            spec.host_runtime_dir.display()
        ))
    })?;
    let overlay_path = spec.host_runtime_dir.join("vm-disk-overlay.qcow2");
    let _ = fs::remove_file(&overlay_path);
    let out = StdCommand::new("qemu-img")
        .args([
            "create",
            "-q",
            "-f",
            "qcow2",
            "-F",
            src_fmt,
            "-b",
            &canon_src.to_string_lossy(),
            &overlay_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| ApiError::internal(format!("failed invoking qemu-img create: {e}")))?;

    if !out.status.success() {
        return Err(ApiError::internal(format!(
            "qemu-img create CoW overlay for {} failed: {}",
            canon_src.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    Ok(Some(DetectedVmDiskImage {
        source_path: canon_src,
        drive_path: overlay_path.clone(),
        drive_format: "qcow2",
        overlay_created: Some(overlay_path),
        direct_bios_boot,
    }))
}
