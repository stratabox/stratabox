//! Information-leakage scrubber for `StorageProvider::pack_diff`.
//!
//! Removes build-time secrets, gold patches, builder-owned files (`scrub_builder_uid`), shell
//! command histories (`.bash_history`, `.ash_history`), and git reflogs (`.git/logs`) from a
//! staged `upper_dir` before compiling it into an immutable EROFS workspace layer. Traversal uses
//! `symlink_metadata` (`lstat`) without following symlinks.

use crate::fs_util::{is_char_whiteout, remove_any_entry, sanitize_relative_path};
use regex::Regex;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};

/// Standard build-time residual file/directory names scrubbed unconditionally during `pack_diff`.
pub const DEFAULT_LEAK_FILENAMES: &[&str] = &[
    ".bash_history",
    ".ash_history",
    ".zsh_history",
    ".python_history",
    ".lesshst",
    ".git-credentials",
    ".netrc",
];

/// Summary of entries removed during `scrub_staged_upper`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubReport {
    pub scrubbed_entries: usize,
    pub removed_paths: Vec<String>,
}

/// Scrub a staged copy of a sandbox `upper_dir` according to:
/// 1. Explicit paths and glob patterns in `scrub_paths` (e.g. `"/root/.secret"`, `"/tmp/*.key"`, `"**/ans*"`).
/// 2. Any entry whose `lstat` owner UID equals `scrub_builder_uid`.
/// 3. Standard build-time leak vectors (`.bash_history`, `.ash_history`, `.git/logs`, `.git-credentials`, `.netrc`).
///
/// Preserves legitimate `c 0:0` overlay whiteout nodes unless explicitly targeted by `scrub_paths`.
pub fn scrub_staged_upper(
    stage_dir: &Path,
    scrub_paths: &[String],
    scrub_builder_uid: Option<u32>,
) -> ApiResult<ScrubReport> {
    let mut report = ScrubReport::default();
    if !stage_dir.exists() {
        return Ok(report);
    }

    let mut glob_matchers: Vec<Regex> = Vec::new();
    let mut exact_rel_targets: Vec<PathBuf> = Vec::new();

    for raw_pattern in scrub_paths {
        let trimmed = raw_pattern.trim();
        if trimmed.is_empty() {
            continue;
        }
        if contains_glob_meta(trimmed) {
            let norm = trimmed.trim_start_matches('/');
            let regex = compile_glob_to_regex(norm)?;
            glob_matchers.push(regex);
        } else {
            let rel = sanitize_relative_path(trimmed)?;
            if !rel.as_os_str().is_empty() {
                exact_rel_targets.push(rel);
            }
        }
    }

    // Pass 1: Remove exact relative paths first.
    for rel in &exact_rel_targets {
        let candidate = stage_dir.join(rel);
        if fs::symlink_metadata(&candidate).is_ok() && remove_any_entry(&candidate)? {
            report.scrubbed_entries += 1;
            report
                .removed_paths
                .push(format!("/{}", rel.to_string_lossy()));
        }
    }

    // Pass 2: Walk remaining staged tree top-down (collecting candidates before removal so we
    // never mutate a directory while `read_dir` is iterating it).
    let mut to_remove: Vec<(PathBuf, String)> = Vec::new();
    collect_scrub_targets(
        stage_dir,
        stage_dir,
        &glob_matchers,
        scrub_builder_uid,
        &mut to_remove,
    )?;

    for (abs_path, rel_display) in to_remove {
        if fs::symlink_metadata(&abs_path).is_ok() && remove_any_entry(&abs_path)? {
            report.scrubbed_entries += 1;
            report.removed_paths.push(format!("/{rel_display}"));
        }
    }

    Ok(report)
}

fn collect_scrub_targets(
    root: &Path,
    curr: &Path,
    globs: &[Regex],
    scrub_builder_uid: Option<u32>,
    out: &mut Vec<(PathBuf, String)>,
) -> ApiResult<()> {
    let entries = fs::read_dir(curr).map_err(|e| {
        ApiError::internal(format!(
            "failed reading stage dir {} during scrub: {e}",
            curr.display()
        ))
    })?;

    for entry in entries {
        let entry = entry.map_err(|e| ApiError::internal(e.to_string()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| ApiError::internal(format!("lstat failed on {}: {e}", path.display())))?;

        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();

        // Check 1: Explicit glob pattern match (matches even whiteouts if explicitly requested).
        let matched_glob = globs.iter().any(|re| re.is_match(&rel));

        // Do not accidentally treat a kernel `c 0:0` whiteout node (owned by root/builder) as a
        // builder file unless the caller explicitly matched its path via `scrub_paths`.
        if is_char_whiteout(&meta) && !matched_glob {
            continue;
        }

        // Check 2: Builder UID separation.
        let matched_uid = scrub_builder_uid.is_some_and(|b_uid| meta.uid() == b_uid);

        // Check 3: Standard build-time leak vectors (`.bash_history`, `.ash_history`, `.git/logs`).
        let matched_builtin_leak = DEFAULT_LEAK_FILENAMES.contains(&name_str.as_ref())
            || rel == ".git/logs"
            || rel.ends_with("/.git/logs");

        if matched_glob || matched_uid || matched_builtin_leak {
            out.push((path, rel));
            // Skip recursing into a directory that is already scheduled for full removal.
            continue;
        }

        if meta.file_type().is_dir() {
            collect_scrub_targets(root, &path, globs, scrub_builder_uid, out)?;
        }
    }

    Ok(())
}

fn contains_glob_meta(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[')
}

/// Translate a POSIX/gitignore-style glob (`*`, `**`, `?`) into an anchored `Regex`.
fn compile_glob_to_regex(glob: &str) -> ApiResult<Regex> {
    let mut rx = String::from("^");
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 2;
                    if i < chars.len() && chars[i] == '/' {
                        i += 1;
                        // `**/` matches zero or more path segments.
                        rx.push_str("(?:.+/)?");
                    } else {
                        rx.push_str(".*");
                    }
                } else {
                    rx.push_str("[^/]*");
                    i += 1;
                }
            }
            '?' => {
                rx.push_str("[^/]");
                i += 1;
            }
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '\\' | '[' | ']' => {
                rx.push('\\');
                rx.push(chars[i]);
                i += 1;
            }
            c => {
                rx.push(c);
                i += 1;
            }
        }
    }
    rx.push('$');
    Regex::new(&rx)
        .map_err(|e| ApiError::invalid_argument(format!("invalid scrub glob {glob:?}: {e}")))
}
