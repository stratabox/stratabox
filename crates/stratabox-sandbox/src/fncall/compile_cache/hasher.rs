//! Compiler command-line parser, workspace-confined `-I`/`-include` validation, and SHA-256 key computation.

use super::toolchain::resolve_host_compiler_binary;
use super::IN_SLOT_RUST_TOOLCHAIN_DIR;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const CACHE_DOMAIN_TAG: &[u8] = b"stratabox-ccache-v1\0";

const COMPILER_RELEVANT_ENV_KEYS: &[&str] = &[
    "CFLAGS",
    "CPPFLAGS",
    "CXXFLAGS",
    "LDFLAGS",
    "RUSTFLAGS",
    "NVCC_PREPEND_FLAGS",
    "NVCC_APPEND_FLAGS",
    "CUDAHOSTCXX",
    "CPATH",
    "C_INCLUDE_PATH",
    "CPLUS_INCLUDE_PATH",
    "LIBRARY_PATH",
];

/// Parsed single-output compiler invocation eligible for content-addressed binary caching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCompileCommand {
    pub compiler_token: String,
    pub compiler_family: String,
    pub normalized_args: Vec<String>,
    pub raw_args_after_compiler: Vec<String>,
    pub output_rel_path: PathBuf,
}

fn classify_compiler_family(program_token: &str) -> Option<&'static str> {
    let base = Path::new(program_token)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program_token);
    if base == "g++" || base == "c++" || base.starts_with("g++-") {
        Some("g++")
    } else if base == "gcc" || base == "cc" || base.starts_with("gcc-") {
        Some("gcc")
    } else if base == "clang++" || base.starts_with("clang++-") {
        Some("clang++")
    } else if base == "clang" || base.starts_with("clang-") {
        Some("clang")
    } else if base == "nvcc" {
        Some("nvcc")
    } else if base == "rustc" {
        Some("rustc")
    } else {
        None
    }
}

/// Tokenize a simple POSIX command string (rejecting shell chaining, redirections, and expansion).
fn split_simple_posix_command(cmd: &str) -> Option<Vec<String>> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }

    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = trimmed.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    let next = chars.next()?;
                    cur.push(next);
                }
                '$' | '`' => return None,
                other => cur.push(other),
            }
            continue;
        }

        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => {
                let next = chars.next()?;
                cur.push(next);
            }
            ';' | '|' | '&' | '>' | '<' | '`' | '$' => return None,
            c if c.is_ascii_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            other => cur.push(other),
        }
    }

    if in_single || in_double {
        return None;
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens)
    }
}

fn sanitize_relative_output_path(raw: &str) -> Option<PathBuf> {
    let stripped = raw.strip_prefix("./").unwrap_or(raw);
    if stripped.is_empty() || stripped.starts_with('/') || stripped.contains('\0') {
        return None;
    }
    let path = Path::new(stripped);
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return None;
                }
                normalized.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if normalized.as_os_str().is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn is_immutable_system_search_prefix(raw: &str) -> bool {
    raw == "/usr"
        || raw.starts_with("/usr/")
        || raw == "/lib"
        || raw.starts_with("/lib/")
        || raw == "/lib64"
        || raw.starts_with("/lib64/")
        || raw == IN_SLOT_RUST_TOOLCHAIN_DIR
        || raw.starts_with("/opt/rust-toolchain/")
}

fn is_safe_compile_search_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\0') {
        return false;
    }
    let p = Path::new(raw);
    for comp in p.components() {
        if matches!(comp, Component::ParentDir | Component::Prefix(_)) {
            return false;
        }
    }
    if p.is_absolute() {
        return is_immutable_system_search_prefix(raw);
    }
    true
}

fn is_safe_workspace_input_arg(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\0') {
        return false;
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return false;
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return false;
        }
    }
    true
}

/// Parse a compiler command line into a [`ParsedCompileCommand`] if it is deterministic and
/// produces a single relative `-o <out>` artifact inside the workspace.
pub fn parse_cacheable_compile_command(cmd: &str) -> Option<ParsedCompileCommand> {
    let tokens = split_simple_posix_command(cmd)?;
    let mut idx = 0usize;
    if idx < tokens.len() {
        let first_base = Path::new(&tokens[idx])
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if matches!(first_base, "sccache" | "ccache") {
            idx += 1;
        }
    }
    let compiler_token = tokens.get(idx)?.clone();
    let family = classify_compiler_family(&compiler_token)?.to_string();
    let rest = &tokens[idx + 1..];
    if rest.is_empty() {
        return None;
    }

    let mut output_rel: Option<PathBuf> = None;
    let mut normalized_args = Vec::with_capacity(rest.len());
    let mut i = 0usize;

    while i < rest.len() {
        let arg = &rest[i];
        if arg == "-" || arg.starts_with('@') {
            return None;
        }
        if matches!(
            arg.as_str(),
            "-E" | "-M"
                | "-MM"
                | "-MD"
                | "-MMD"
                | "-v"
                | "--version"
                | "-V"
                | "--emit=dep-info"
                | "--print"
                | "-Xpreprocessor"
        ) || arg.starts_with("--print=")
            || arg.starts_with("-Wp,")
        {
            return None;
        }

        if arg == "-o" {
            let out_val = rest.get(i + 1)?;
            if output_rel.is_some() {
                return None;
            }
            let rel = sanitize_relative_output_path(out_val)?;
            normalized_args.push("-o".to_string());
            normalized_args.push(rel.to_string_lossy().into_owned());
            output_rel = Some(rel);
            i += 2;
            continue;
        }
        if let Some(attached_out) = arg.strip_prefix("-o") {
            if !attached_out.is_empty() {
                if output_rel.is_some() {
                    return None;
                }
                let rel = sanitize_relative_output_path(attached_out)?;
                normalized_args.push("-o".to_string());
                normalized_args.push(rel.to_string_lossy().into_owned());
                output_rel = Some(rel);
                i += 1;
                continue;
            }
        }

        if matches!(
            arg.as_str(),
            "-I" | "-isystem"
                | "-iquote"
                | "-idirafter"
                | "-include"
                | "-imacros"
                | "-iprefix"
                | "-iwithprefix"
                | "-iwithprefixbefore"
                | "-isysroot"
                | "--sysroot"
                | "-L"
        ) {
            let path_val = rest.get(i + 1)?;
            if !is_safe_compile_search_path(path_val) {
                return None;
            }
            normalized_args.push(arg.clone());
            normalized_args.push(path_val.clone());
            i += 2;
            continue;
        }

        let mut matched_attached_search = false;
        for prefix in [
            "-include=",
            "--sysroot=",
            "-isystem",
            "-iquote",
            "-idirafter",
            "-include",
            "-imacros",
            "-I",
            "-L",
        ] {
            if let Some(attached) = arg.strip_prefix(prefix) {
                if !attached.is_empty() {
                    if !is_safe_compile_search_path(attached) {
                        return None;
                    }
                    matched_attached_search = true;
                    break;
                }
            }
        }
        if !matched_attached_search && !arg.starts_with('-') && !is_safe_workspace_input_arg(arg) {
            return None;
        }

        normalized_args.push(arg.clone());
        i += 1;
    }

    let output_rel_path = output_rel?;
    Some(ParsedCompileCommand {
        compiler_token,
        compiler_family: family,
        normalized_args,
        raw_args_after_compiler: rest.to_vec(),
        output_rel_path,
    })
}

fn hash_len_prefixed_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn collect_sorted_regular_files(
    root: &Path,
    skip_rel: Option<&Path>,
    out: &mut Vec<(String, Vec<u8>)>,
) -> io::Result<()> {
    if !root.exists() {
        return Ok(());
    }
    let mut stack = vec![(root.to_path_buf(), PathBuf::new())];
    let mut temp_entries = Vec::new();

    while let Some((cur_dir, rel_dir)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur_dir) else {
            continue;
        };
        let mut dir_items: Vec<_> = rd.flatten().collect();
        dir_items.sort_by_key(|e| e.file_name());
        for ent in dir_items {
            let fname = ent.file_name();
            if fname.to_str().is_some_and(|s| s.starts_with(".stratabox_")) {
                continue;
            }
            let full = ent.path();
            let Ok(meta) = fs::symlink_metadata(&full) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = rel_dir.join(&fname);
            if Some(rel.as_path()) == skip_rel {
                continue;
            }
            if meta.is_dir() {
                stack.push((full, rel));
            } else if meta.is_file() {
                let bytes = fs::read(&full)?;
                let rel_key = rel.to_string_lossy().replace('\\', "/");
                temp_entries.push((rel_key, bytes));
            }
        }
    }

    temp_entries.sort_by(|a, b| a.0.cmp(&b.0));
    out.extend(temp_entries);
    Ok(())
}

/// Compute a collision-safe SHA-256 hex digest over compiler binary identity, flags, compiler env,
/// and all workspace source/header files.
pub fn compute_compile_cache_key(
    parsed: &ParsedCompileCommand,
    work_dir: &Path,
    env: &BTreeMap<String, String>,
) -> io::Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(CACHE_DOMAIN_TAG);

    if let Some(real_bin) = resolve_host_compiler_binary(&parsed.compiler_token) {
        let meta = fs::metadata(&real_bin)?;
        hash_len_prefixed_bytes(&mut hasher, real_bin.to_string_lossy().as_bytes());
        hasher.update(meta.len().to_le_bytes());
        hasher.update(meta.mtime().to_le_bytes());
        hasher.update(meta.mtime_nsec().to_le_bytes());
    } else {
        hash_len_prefixed_bytes(&mut hasher, parsed.compiler_family.as_bytes());
        hash_len_prefixed_bytes(&mut hasher, parsed.compiler_token.as_bytes());
    }

    hasher.update((parsed.normalized_args.len() as u64).to_le_bytes());
    for arg in &parsed.normalized_args {
        hash_len_prefixed_bytes(&mut hasher, arg.as_bytes());
    }

    let mut relevant_env = Vec::new();
    for &key in COMPILER_RELEVANT_ENV_KEYS {
        if let Some(val) = env.get(key) {
            relevant_env.push((key, val.as_str()));
        }
    }
    hasher.update((relevant_env.len() as u64).to_le_bytes());
    for (k, v) in relevant_env {
        hash_len_prefixed_bytes(&mut hasher, k.as_bytes());
        hash_len_prefixed_bytes(&mut hasher, v.as_bytes());
    }

    let mut files = Vec::new();
    collect_sorted_regular_files(work_dir, Some(&parsed.output_rel_path), &mut files)?;

    hasher.update((files.len() as u64).to_le_bytes());
    for (rel_path, content) in &files {
        hash_len_prefixed_bytes(&mut hasher, rel_path.as_bytes());
        hash_len_prefixed_bytes(&mut hasher, content);
    }

    Ok(hex::encode(hasher.finalize()))
}
