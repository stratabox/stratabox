//! Tenant environment, `pids.max`, `init_dirs`, and symlink-safe rootfs `/etc/resolv.conf`
//! sanitization for Container and VM sandboxes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};

/// Minimum safe per-sandbox `pids.max` floor when a tenant requests a lower limit via
/// `STRATABOX_PIDS_MAX` (retains headroom for PID 1 reaper, `aether`, `chronus`, and a shell).
pub const MIN_SAFE_PIDS_MAX: u32 = 16;

/// Compute the effective cgroup v2 `pids.max` for a sandbox, clamped to
/// `[MIN_SAFE_PIDS_MAX.min(node_cap), node_cap]`.
pub fn clamp_sandbox_pids_max(env: &BTreeMap<String, String>, node_pids_max: u32) -> u32 {
    let cap = node_pids_max.max(4);
    let floor = MIN_SAFE_PIDS_MAX.min(cap);

    let raw_val = env.get("STRATABOX_PIDS_MAX").or_else(|| {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("STRATABOX_PIDS_MAX"))
            .map(|(_, v)| v)
    });

    let Some(raw) = raw_val else {
        return cap;
    };

    match raw.trim().parse::<u32>() {
        Ok(v) if v > 0 => {
            let clamped = v.clamp(floor, cap);
            if v > cap {
                tracing::warn!(
                    requested = v,
                    node_cap = cap,
                    effective = clamped,
                    "clamping untrusted tenant STRATABOX_PIDS_MAX to node ceiling"
                );
            }
            clamped
        }
        _ => {
            tracing::warn!(
                raw_value = %raw,
                fallback = cap,
                "invalid tenant STRATABOX_PIDS_MAX; falling back to node default ceiling"
            );
            cap
        }
    }
}

/// Returns `true` if `key` is a reserved platform or security environment variable that untrusted
/// tenants must not inject into Container (`aether`) or VM runtime environments.
pub fn is_blocked_container_tenant_env_key(key: &str) -> bool {
    if key == "STRATABOX_OCI_WORKDIR" {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    upper.starts_with("STRATABOX_")
        || upper.starts_with("__STRATABOX_")
        || upper == "VM_IMAGE"
        || matches!(
            upper.as_str(),
            "LD_PRELOAD"
                | "LD_AUDIT"
                | "CUDA_VISIBLE_DEVICES"
                | "NVIDIA_VISIBLE_DEVICES"
                | "ROCR_VISIBLE_DEVICES"
                | "HIP_VISIBLE_DEVICES"
        )
}

/// Sanitize tenant-supplied `env` entries for Container / VM sandboxes.
pub fn sanitize_container_tenant_env(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in env {
        if k.is_empty()
            || k.contains('=')
            || k.contains('\0')
            || v.contains('\0')
            || is_blocked_container_tenant_env_key(k)
        {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

/// Validate and normalize a single `CreateSandboxRequest::init_dirs` entry into a clean
/// absolute path (e.g. `"/logs/agent"`).
pub fn sanitize_init_dir(raw: &str) -> Option<String> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.contains('\0')
        || raw.contains('\n')
        || raw.contains('\r')
    {
        return None;
    }

    let mut segments: Vec<&str> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_str()?;
                if s.is_empty() || s == "." || s == ".." {
                    return None;
                }
                segments.push(s);
            }
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }

    let first = *segments.first()?;
    if matches!(first, ".stratabox" | "proc" | "sys" | "dev") {
        return None;
    }

    Some(format!("/{}", segments.join("/")))
}

/// Sanitize and deduplicate `init_dirs` in deterministic order.
pub fn sanitize_init_dirs(init_dirs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in init_dirs {
        if let Some(clean) = sanitize_init_dir(raw) {
            if seen.insert(clean.clone()) {
                out.push(clean);
            }
        }
    }
    out
}

/// Safely create every valid absolute path in `init_dirs` inside a container's `merged_dir`
/// (`0o755`), walking segment-by-segment without ever following symlinks.
pub fn create_init_dirs_in_rootfs(merged_dir: &Path, init_dirs: &[String]) -> ApiResult<()> {
    for clean in sanitize_init_dirs(init_dirs) {
        let mut cur = merged_dir.to_path_buf();
        for seg in clean.trim_start_matches('/').split('/') {
            if seg.is_empty() {
                continue;
            }
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        tracing::warn!(
                            path = %clean,
                            segment = %cur.display(),
                            "skipping init_dir creation across non-directory or symlink"
                        );
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                    Ok(()) => {
                        let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(0o755));
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => {
                        return Err(ApiError::internal(format!(
                            "failed creating init_dir '{}' at {}: {err}",
                            clean,
                            cur.display()
                        )));
                    }
                },
                Err(e) => {
                    return Err(ApiError::internal(format!(
                        "failed statting init_dir '{}' at {}: {e}",
                        clean,
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Safely prepare `<merged>/etc/resolv.conf` as a regular bind-mount target without following
/// an image-controlled `<merged>/etc` symlink onto the host filesystem.
///
/// Returns `Some(<merged>/etc/resolv.conf)` when `<merged>/etc` is verified to be a real
/// non-symlink directory inside `merged`, or `None` if `<merged>/etc` is a symlink or non-directory.
pub(crate) fn prepare_rootfs_resolv_conf_target(merged: &Path) -> Option<PathBuf> {
    let etc_dir = merged.join("etc");
    match fs::symlink_metadata(&etc_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                tracing::warn!(
                    etc_path = %etc_dir.display(),
                    "skipping host-side /etc/resolv.conf mountpoint prep because rootfs /etc is a symlink or non-directory"
                );
                return None;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if fs::create_dir(&etc_dir).is_err() {
                return None;
            }
            let _ = fs::set_permissions(&etc_dir, fs::Permissions::from_mode(0o755));
        }
        Err(_) => return None,
    }

    let resolv_dst = etc_dir.join("resolv.conf");
    match fs::symlink_metadata(&resolv_dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                // Safe because `etc_dir` was verified above via `lstat` to be a real directory
                // inside `merged`; `remove_file` unlinks the symlink entry itself without following it.
                if meta.file_type().is_dir() {
                    return None;
                }
                let _ = fs::remove_file(&resolv_dst);
            } else {
                return Some(resolv_dst);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }

    let _ = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&resolv_dst);
    fs::symlink_metadata(&resolv_dst)
        .ok()
        .filter(|m| m.file_type().is_file() && !m.file_type().is_symlink())
        .map(|_| resolv_dst)
}
