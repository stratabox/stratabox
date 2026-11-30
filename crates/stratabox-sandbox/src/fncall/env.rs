//! Tenant environment sanitization, `/etc` templates, and per-slot workspace staging.

use crate::container::clamp_sandbox_pids_max;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};

/// Clamp tenant-supplied `STRATABOX_PIDS_MAX` for an `FnCall` invocation to
/// `[MIN_SAFE_PIDS_MAX.min(slot_pids_max), slot_pids_max]`.
pub fn clamp_fncall_pids_max(env: &BTreeMap<String, String>, slot_pids_max: u32) -> u32 {
    clamp_sandbox_pids_max(env, slot_pids_max)
}

/// Returns `true` if `key` is a reserved platform, GPU-lease, or dynamic-linker environment
/// variable that untrusted `FnCall` callers must not override via `req.env`.
pub fn is_blocked_fncall_tenant_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("STRATABOX_")
        || upper.starts_with("__STRATABOX_")
        || matches!(
            upper.as_str(),
            "CUDA_VISIBLE_DEVICES"
                | "NVIDIA_VISIBLE_DEVICES"
                | "ROCR_VISIBLE_DEVICES"
                | "HIP_VISIBLE_DEVICES"
                | "LD_PRELOAD"
                | "LD_AUDIT"
                | "VM_IMAGE"
        )
}

/// Sanitize tenant-supplied `FnCallInvokeRequest::env`, stripping internal `STRATABOX_*`
/// variables, GPU device lease overrides, `LD_PRELOAD`/`LD_AUDIT`, and malformed entries.
pub fn sanitize_fncall_tenant_env(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in env {
        if k.is_empty()
            || k.contains('=')
            || k.contains('\0')
            || v.contains('\0')
            || is_blocked_fncall_tenant_env_key(k)
        {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

pub(super) fn prepare_etc_templates(etc_tpl_dir: &Path) -> ApiResult<()> {
    fs::create_dir_all(etc_tpl_dir).map_err(|e| ApiError::internal(e.to_string()))?;
    fs::write(
        etc_tpl_dir.join("passwd"),
        b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    fs::write(etc_tpl_dir.join("group"), b"root:x:0:\nnogroup:x:65534:\n")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    fs::write(etc_tpl_dir.join("hosts"), b"127.0.0.1\tlocalhost\n")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    fs::write(
        etc_tpl_dir.join("nsswitch.conf"),
        b"passwd: files\ngroup: files\nhosts: files\n",
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(())
}

pub(super) fn default_source_filename(lang: &str) -> &'static str {
    match lang.trim().to_ascii_lowercase().as_str() {
        "python" | "python3" | "py" => "main.py",
        "c" => "main.c",
        "cpp" | "c++" | "cxx" => "main.cpp",
        "cuda" | "cu" => "main.cu",
        "rust" | "rs" => "main.rs",
        "go" | "golang" => "main.go",
        "javascript" | "js" | "node" => "main.js",
        _ => "main.sh",
    }
}

pub(super) fn default_commands_for_language(lang: &str) -> (Option<&'static str>, &'static str) {
    match lang.trim().to_ascii_lowercase().as_str() {
        "python" | "python3" | "py" => (None, "python3 -I main.py"),
        "c" => (Some("gcc -O2 main.c -o a.out -lm"), "./a.out"),
        "cpp" | "c++" | "cxx" => (Some("g++ -O2 -std=c++20 main.cpp -o a.out"), "./a.out"),
        "cuda" | "cu" => (Some("nvcc -O2 main.cu -o a.out"), "./a.out"),
        "rust" | "rs" => (Some("rustc -O main.rs -o a.out"), "./a.out"),
        "go" | "golang" => (Some("go build -o a.out main.go"), "./a.out"),
        "javascript" | "js" | "node" => (None, "node main.js"),
        _ => (None, "bash main.sh"),
    }
}

pub(super) fn stage_workspace_files(
    work_dir: &Path,
    main_filename: &str,
    code: &str,
    files: &BTreeMap<String, String>,
    files_b64: &BTreeMap<String, String>,
) -> ApiResult<()> {
    for (rel, content) in files {
        let dst = safe_join_rel(work_dir, rel)?;
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p).map_err(|e| ApiError::internal(e.to_string()))?;
        }
        fs::write(&dst, content.as_bytes()).map_err(|e| ApiError::internal(e.to_string()))?;
    }

    for (rel, b64) in files_b64 {
        let bytes = B64.decode(b64).map_err(|e| {
            ApiError::invalid_argument(format!("invalid base64 in files_b64[{rel}]: {e}"))
        })?;
        let dst = safe_join_rel(work_dir, rel)?;
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p).map_err(|e| ApiError::internal(e.to_string()))?;
        }
        fs::write(&dst, &bytes).map_err(|e| ApiError::internal(e.to_string()))?;
    }

    let main_path = work_dir.join(main_filename);
    if !code.is_empty() || !main_path.exists() {
        fs::write(&main_path, code.as_bytes()).map_err(|e| ApiError::internal(e.to_string()))?;
    }
    Ok(())
}

fn safe_join_rel(base: &Path, rel: &str) -> ApiResult<PathBuf> {
    let trimmed = rel.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument("empty relative file path"));
    }
    let rel_path = Path::new(trimmed);
    for comp in rel_path.components() {
        if matches!(
            comp,
            std::path::Component::ParentDir | std::path::Component::RootDir
        ) {
            return Err(ApiError::invalid_argument(format!(
                "path traversal not permitted in FnCall file '{rel}'"
            )));
        }
    }
    Ok(base.join(rel_path))
}

fn is_valid_posix_env_name(k: &str) -> bool {
    let mut chars = k.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Render a POSIX `/bin/sh` wrapper script that exports sanitized `env` entries and executes
/// `target_script_path` without exposing arbitrary values to shell expansion.
pub(crate) fn render_fncall_env_wrapper(
    env: &BTreeMap<String, String>,
    target_script_path: &str,
) -> String {
    let mut script = String::new();
    for (k, v) in env {
        if !is_valid_posix_env_name(k) || v.contains('\0') || is_blocked_fncall_tenant_env_key(k) {
            continue;
        }
        let escaped = v.replace('\'', "'\\''");
        script.push_str("export ");
        script.push_str(k);
        script.push_str("='");
        script.push_str(&escaped);
        script.push_str("'\n");
    }
    script.push_str("exec /bin/sh ");
    script.push_str(target_script_path);
    script.push('\n');
    script
}

/// Recursively collect regular files under `workspace_dir` as `(rel_posix_path -> base64)` before
/// scratch cleanup, skipping symlinks and special files while enforcing `max_total_bytes`.
pub(crate) fn collect_workspace_output_files(
    workspace_dir: &Path,
    max_total_bytes: usize,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut total_bytes = 0usize;
    let mut stack = vec![(workspace_dir.to_path_buf(), PathBuf::new())];

    while let Some((cur_dir, rel_dir)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur_dir) else {
            continue;
        };
        let mut items: Vec<_> = rd.flatten().collect();
        items.sort_by_key(|e| e.file_name());

        for ent in items {
            let full = ent.path();
            let Ok(meta) = fs::symlink_metadata(&full) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            let rel = rel_dir.join(ent.file_name());
            if ft.is_dir() {
                stack.push((full, rel));
            } else if ft.is_file() {
                let len = meta.len() as usize;
                if total_bytes.saturating_add(len) > max_total_bytes {
                    continue;
                }
                if let Ok(bytes) = fs::read(&full) {
                    if total_bytes.saturating_add(bytes.len()) <= max_total_bytes {
                        total_bytes = total_bytes.saturating_add(bytes.len());
                        let rel_key = rel.to_string_lossy().replace('\\', "/");
                        out.insert(rel_key, B64.encode(&bytes));
                    }
                }
            }
        }
    }

    out
}
