//! Rule parser, forge path/query matcher, URL normalization, and TLS `ClientHello` SNI extractor.

use super::{BlockedRepoRule, ForgeScope};
use stratabox_proto::{ApiError, ApiResult};

/// Known public code forges where unscoped `"owner/repo"` entries apply and where opaque
/// TLS `CONNECT` tunnels must be denied when a repo rule covers that forge.
const PUBLIC_FORGE_HOSTS: &[&str] = &[
    "github.com",
    "www.github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
    "gist.github.com",
    "objects.githubusercontent.com",
    "gitlab.com",
    "www.gitlab.com",
    "bitbucket.org",
    "www.bitbucket.org",
    "huggingface.co",
    "hf.co",
];

const GITHUB_FAMILY_HOSTS: &[&str] = &[
    "github.com",
    "www.github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
    "gist.github.com",
    "objects.githubusercontent.com",
];

pub(super) fn parse_blocked_repo_rule(raw: &str) -> ApiResult<BlockedRepoRule> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ApiError::invalid_argument(format!(
            "invalid blocked_repos entry '{raw}': must be non-empty without whitespace"
        )));
    }

    let mut body = strip_known_scheme(trimmed).to_string();

    // Support SCP-style git URLs (`git@github.com:django/django.git`).
    if let Some((before_slash, _)) = body.split_once(':') {
        if before_slash.contains('@') && !before_slash.contains('/') {
            if let Some((_, after_at)) = body.split_once('@') {
                body = after_at.replacen(':', "/", 1);
            }
        }
    }

    // Strip query / fragment if present.
    if let Some((before_q, _)) = body.split_once('?') {
        body = before_q.to_string();
    }
    if let Some((before_f, _)) = body.split_once('#') {
        body = before_f.to_string();
    }

    let decoded = percent_decode_str(&body);
    let raw_parts: Vec<&str> = decoded
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if raw_parts.is_empty() {
        return Err(ApiError::invalid_argument(format!(
            "invalid blocked_repos entry '{raw}': missing repository or host"
        )));
    }
    if raw_parts.contains(&".") || raw_parts.contains(&"..") {
        return Err(ApiError::invalid_argument(format!(
            "invalid blocked_repos entry '{raw}': relative path segments are not allowed"
        )));
    }

    let first = raw_parts[0];
    let first_looks_like_host = first.contains('.')
        || first.contains(':')
        || first.starts_with('[')
        || first.eq_ignore_ascii_case("localhost")
        || first.contains('@');

    if first_looks_like_host {
        let host = normalize_host(first);
        if host.is_empty() {
            return Err(ApiError::invalid_argument(format!(
                "invalid host in blocked_repos entry '{raw}'"
            )));
        }

        if raw_parts.len() == 1 {
            let github_family = is_github_family_host(&host);
            let canonical_host = if github_family {
                "github.com".to_string()
            } else {
                host.clone()
            };
            return Ok(BlockedRepoRule::HostOnly {
                canonical: canonical_host,
                host,
                github_family,
            });
        }

        let mut repo_segs: Vec<String> = raw_parts[1..]
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        // Normalize `api.github.com/repos/owner/repo` -> `github.com/owner/repo`.
        if is_github_family_host(&host) && repo_segs.first().map(String::as_str) == Some("repos") {
            repo_segs.remove(0);
        }
        if let Some(last) = repo_segs.last_mut() {
            *last = strip_git_suffix(last).to_string();
        }
        repo_segs.retain(|s| !s.is_empty());

        if repo_segs.len() < 2 {
            return Err(ApiError::invalid_argument(format!(
                "invalid blocked_repos entry '{raw}': expected '<host>/<owner>/<repo>' or '<owner>/<repo>'"
            )));
        }

        if is_github_family_host(&host) {
            let repo_segs_two = repo_segs[..2].to_vec();
            let canonical = format!("github.com/{}", repo_segs_two.join("/"));
            return Ok(BlockedRepoRule::Repo {
                canonical,
                scope: ForgeScope::GitHub,
                segments: repo_segs_two,
            });
        }

        let canonical = format!("{host}/{}", repo_segs.join("/"));
        Ok(BlockedRepoRule::Repo {
            canonical,
            scope: ForgeScope::CustomHost(host),
            segments: repo_segs,
        })
    } else {
        if raw_parts.len() < 2 {
            return Err(ApiError::invalid_argument(format!(
                "invalid blocked_repos entry '{raw}': expected 'owner/repo'"
            )));
        }
        let mut segs: Vec<String> = raw_parts.iter().map(|s| s.to_ascii_lowercase()).collect();
        if let Some(last) = segs.last_mut() {
            *last = strip_git_suffix(last).to_string();
        }
        if segs.iter().any(|s| s.is_empty()) {
            return Err(ApiError::invalid_argument(format!(
                "invalid blocked_repos entry '{raw}': empty owner or repo name"
            )));
        }
        let canonical = segs.join("/");
        Ok(BlockedRepoRule::Repo {
            canonical,
            scope: ForgeScope::AnyForge,
            segments: segs,
        })
    }
}

pub(super) fn strip_known_scheme(s: &str) -> &str {
    for prefix in [
        "git+https://",
        "git+http://",
        "git+ssh://",
        "https://",
        "http://",
        "git://",
        "ssh://",
    ] {
        if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return &s[prefix.len()..];
        }
    }
    s
}

pub(crate) fn normalize_host(raw_host: &str) -> String {
    let without_userinfo = match raw_host.rsplit_once('@') {
        Some((_, host_part)) => host_part,
        None => raw_host,
    };
    let trimmed = without_userinfo.trim().trim_end_matches('.');
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((inside, _)) = rest.split_once(']') {
            return inside.to_ascii_lowercase();
        }
    }
    let host_only = match trimmed.rsplit_once(':') {
        Some((h, port)) if !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed,
    };
    host_only.to_ascii_lowercase()
}

fn strip_git_suffix(mut s: &str) -> &str {
    while s.len() > 4 && s[s.len() - 4..].eq_ignore_ascii_case(".git") {
        s = &s[..s.len() - 4];
    }
    s
}

pub(super) fn is_github_family_host(host: &str) -> bool {
    GITHUB_FAMILY_HOSTS.contains(&host) || host.ends_with(".githubusercontent.com")
}

pub(super) fn is_public_forge_host(host: &str) -> bool {
    PUBLIC_FORGE_HOSTS.contains(&host) || host.ends_with(".githubusercontent.com")
}

pub(super) fn host_matches_rule(req_host: &str, rule_host: &str, github_family: bool) -> bool {
    if github_family {
        return is_github_family_host(req_host);
    }
    let req_clean = req_host.strip_prefix("www.").unwrap_or(req_host);
    let rule_clean = rule_host.strip_prefix("www.").unwrap_or(rule_host);
    req_clean == rule_clean
}

pub(super) fn scope_allows_matching(
    scope: &ForgeScope,
    req_host: Option<&str>,
    segs: &[String],
) -> bool {
    match scope {
        ForgeScope::AnyForge => true,
        ForgeScope::GitHub => {
            if let Some(h) = req_host {
                if is_github_family_host(h) {
                    return true;
                }
            }
            segs.first()
                .is_some_and(|first| is_github_family_host(first))
        }
        ForgeScope::CustomHost(rule_host) => {
            if let Some(h) = req_host {
                if host_matches_rule(h, rule_host, false) {
                    return true;
                }
            }
            segs.first()
                .is_some_and(|first| host_matches_rule(first, rule_host, false))
        }
    }
}

pub(super) fn path_matches_repo(
    path_segs: &[String],
    target_segs: &[String],
    scope: &ForgeScope,
) -> bool {
    if path_segs.len() < target_segs.len() {
        return false;
    }

    let mut candidate_offsets = vec![0usize];

    if path_segs.first().map(String::as_str) == Some("repos")
        || path_segs.first().map(String::as_str) == Some("projects")
    {
        candidate_offsets.push(1);
    }
    if let Some(first) = path_segs.first() {
        let embedded_ok = match scope {
            ForgeScope::AnyForge => is_public_forge_host(first) || first.contains('.'),
            ForgeScope::GitHub => is_github_family_host(first),
            ForgeScope::CustomHost(h) => host_matches_rule(first, h, false),
        };
        if embedded_ok {
            candidate_offsets.push(1);
            if path_segs.get(1).map(String::as_str) == Some("repos") {
                candidate_offsets.push(2);
            }
        }
    }
    if path_segs.len() >= 2 && path_segs[0] == "v3" && path_segs[1] == "repos" {
        candidate_offsets.push(2);
    }
    if path_segs.len() >= 3
        && path_segs[0] == "api"
        && ((path_segs[1] == "v3" && path_segs[2] == "repos")
            || (path_segs[1] == "v4" && path_segs[2] == "projects")
            || (path_segs[1] == "v1" && path_segs[2] == "repos"))
    {
        candidate_offsets.push(3);
    }

    let n = target_segs.len();
    for start in candidate_offsets {
        if start + n > path_segs.len() {
            continue;
        }
        let mut all_match = true;
        for i in 0..n {
            let actual = if i + 1 == n {
                strip_git_suffix(&path_segs[start + i])
            } else {
                path_segs[start + i].as_str()
            };
            if actual != target_segs[i] {
                all_match = false;
                break;
            }
        }
        if all_match {
            return true;
        }
    }

    false
}

pub(super) fn query_references_blocked_repo(
    path_segs: &[String],
    decoded_query_lower: &str,
    repo_slash: &str,
) -> bool {
    let is_search = path_segs.iter().any(|s| s == "search" || s == "graphql");
    if !is_search {
        return false;
    }
    decoded_query_lower.contains(repo_slash)
}

pub(super) fn normalize_url_segments(decoded_path: &str) -> Vec<String> {
    let mut stack: Vec<String> = Vec::new();
    for raw_seg in decoded_path.split('/') {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        if raw_seg == ".." {
            stack.pop();
            continue;
        }
        stack.push(raw_seg.to_ascii_lowercase());
    }
    stack
}

pub(crate) fn percent_decode_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extract TLS `ClientHello` Server Name Indication (SNI) hostname from the initial bytes of a
/// TCP stream without requiring any TLS termination crate.
pub fn extract_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let hs = buf.get(5..5usize.saturating_add(rec_len).min(buf.len()))?;
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }
    let mut pos = 38usize;
    let sid_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    let cs_len = u16::from_be_bytes([*hs.get(pos)?, *hs.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    let comp_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total_len).min(hs.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        let ext_data = hs.get(pos..pos.checked_add(ext_len)?)?;
        if ext_type == 0x0000 && ext_data.len() >= 5 {
            let mut sni_pos = 2usize;
            while sni_pos + 3 <= ext_data.len() {
                let name_type = ext_data[sni_pos];
                let name_len =
                    u16::from_be_bytes([ext_data[sni_pos + 1], ext_data[sni_pos + 2]]) as usize;
                sni_pos += 3;
                let name_bytes = ext_data.get(sni_pos..sni_pos.checked_add(name_len)?)?;
                if name_type == 0 {
                    if let Ok(host) = std::str::from_utf8(name_bytes) {
                        return Some(normalize_host(host));
                    }
                }
                sni_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}
