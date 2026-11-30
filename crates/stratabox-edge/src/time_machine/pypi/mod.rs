//! PyPI Time-Machine filtering across PEP 691 Simple JSON, PEP 503 Simple HTML (with automatic
//! JSON metadata consultation when `<a>` tags omit `data-upload-time`), and `/pypi/{pkg}/json`.

mod pep503_html;
mod pep691_json;

#[cfg(test)]
mod tests;

pub use pep503_html::{filter_pep503_simple_html, html_has_anchor_without_upload_time};
pub use pep691_json::{
    extract_timestamps_from_pep691_json, extract_timestamps_from_pypi_json,
    filter_pep691_simple_json, filter_pypi_package_json,
};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use std::collections::BTreeMap;

/// Outcome of filtering a PyPI Simple JSON, Simple HTML, or `/pypi/{pkg}/json` payload.
#[derive(Debug)]
pub enum PypiFilterOutcome {
    /// At least one release/artifact survived (or no `knowledge_cutoff` was active).
    Allowed {
        body: Vec<u8>,
        filtered_count: u64,
        approved_artifacts: BTreeMap<String, String>,
        approved_filenames: Vec<String>,
        rejected_filenames: Vec<String>,
    },
    /// Every release/file in this package post-dates `knowledge_cutoff` (`404 Not Found`).
    AllFilteredOut {
        filtered_count: u64,
        rejected_filenames: Vec<String>,
    },
}

/// Normalize a Python distribution name per PEP 503 (`re.sub(r"[-_.]+", "-", name).lower()`).
pub fn normalize_pep503_package_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !prev_dash {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        }
    }
    out.trim_matches('-').to_string()
}

/// Extract the normalized PEP 503 distribution name from a wheel or sdist filename
/// (e.g. `"Django-5.2-py3-none-any.whl"` -> `Some("django")`,
/// `"scikit_learn-1.5.0.tar.gz"` -> `Some("scikit-learn")`).
pub fn extract_pypi_pkg_from_filename(filename: &str) -> Option<String> {
    let clean = filename.split(['?', '#']).next().unwrap_or(filename);
    let base = clean.rsplit('/').next().unwrap_or(clean);
    if let Some(stem) = base.strip_suffix(".whl") {
        let dist = stem.split('-').next()?;
        let norm = normalize_pep503_package_name(dist);
        return (!norm.is_empty()).then_some(norm);
    }
    for ext in [".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".egg"] {
        if base.len() > ext.len() && base[base.len() - ext.len()..].eq_ignore_ascii_case(ext) {
            let stem = &base[..base.len() - ext.len()];
            // Split at the first `-<digit>` boundary (`my-pkg-1.2.0` -> `my-pkg`).
            let bytes = stem.as_bytes();
            for i in 1..bytes.len().saturating_sub(1) {
                if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
                    let norm = normalize_pep503_package_name(&stem[..i]);
                    if !norm.is_empty() {
                        return Some(norm);
                    }
                }
            }
        }
    }
    None
}

pub(super) fn filename_from_url(url: &str) -> &str {
    let without_frag = url.split(['#', '?']).next().unwrap_or(url);
    without_frag.rsplit('/').next().unwrap_or(without_frag)
}

pub(super) fn filename_matches_version(filename_lower: &str, version: &str) -> bool {
    let ver_lower = version.to_ascii_lowercase();
    let needle_dash = format!("-{ver_lower}-");
    if filename_lower.contains(&needle_dash) {
        return true;
    }
    for ext in [".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".whl"] {
        let suffix = format!("-{ver_lower}{ext}");
        if filename_lower.ends_with(&suffix) {
            return true;
        }
    }
    false
}

/// Resolve `raw_url` against `upstream_page_url` and rewrite it into a gateway-routed URL
/// (`{gateway_artifact_prefix}/{b64_key}/{filename}[#fragment]`) that preserves the exact trailing
/// filename and `#sha256=...` fragment expected by `pip` and `uv`.
pub fn rewrite_pypi_artifact_url(
    raw_url: &str,
    upstream_page_url: &str,
    gateway_artifact_prefix: &str,
) -> (String, Option<(String, String)>) {
    let (url_no_frag, frag_opt) = match raw_url.split_once('#') {
        Some((u, f)) => (u, Some(f)),
        None => (raw_url, None),
    };
    let resolved = resolve_relative_http_url(upstream_page_url, url_no_frag);
    let fname = filename_from_url(&resolved);
    if fname.is_empty() {
        return (raw_url.to_string(), None);
    }
    let key = URL_SAFE_NO_PAD.encode(resolved.as_bytes());
    let prefix = gateway_artifact_prefix.trim_end_matches('/');
    let mut rewritten = format!("{prefix}/{key}/{fname}");
    if let Some(frag) = frag_opt {
        rewritten.push('#');
        rewritten.push_str(frag);
    }
    (rewritten, Some((key, resolved)))
}

pub(crate) fn resolve_relative_http_url(base_url: &str, target: &str) -> String {
    let trimmed = target.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    let Some((scheme, after_scheme)) = base_url.split_once("://") else {
        return trimmed.to_string();
    };
    if let Some(protocol_rel) = trimmed.strip_prefix("//") {
        return format!("{scheme}://{protocol_rel}");
    }
    let (authority, base_path) = match after_scheme.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (after_scheme, "/".to_string()),
    };
    if trimmed.starts_with('/') {
        return format!("{scheme}://{authority}{trimmed}");
    }

    let base_dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    let combined = format!("{base_dir}{trimmed}");
    let (path_only, query_opt) = match combined.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (combined.as_str(), None),
    };

    let mut stack = Vec::new();
    for seg in path_only.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
            continue;
        }
        stack.push(seg);
    }
    let mut out = format!("{scheme}://{authority}/{}", stack.join("/"));
    if path_only.ends_with('/') && !out.ends_with('/') {
        out.push('/');
    }
    if let Some(q) = query_opt {
        out.push('?');
        out.push_str(q);
    }
    out
}
