//! Git smart-HTTP, forge REST/raw/archive URL, and HTTPS `CONNECT` / TLS SNI enforcement
//! for `blocked_repos` anti-contamination policies.

mod parser_sni;

#[cfg(test)]
mod tests;

pub use parser_sni::extract_tls_client_hello_sni;
pub(crate) use parser_sni::{normalize_host, percent_decode_str};

use parser_sni::{
    host_matches_rule, is_github_family_host, is_public_forge_host, normalize_url_segments,
    parse_blocked_repo_rule, path_matches_repo, query_references_blocked_repo,
    scope_allows_matching, strip_known_scheme,
};
use stratabox_proto::ApiResult;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ForgeScope {
    /// Matches any git smart-HTTP endpoint or known forge (`"owner/repo"`).
    AnyForge,
    /// Matches all GitHub web, API, raw, and codeload hosts (`"github.com/owner/repo"`).
    GitHub,
    /// Matches a specific custom host (`"gitlab.example.com/group/repo"`).
    CustomHost(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BlockedRepoRule {
    /// Blocks an entire forge/git host (`"github.com"`, `"git.internal.corp"`).
    HostOnly {
        canonical: String,
        host: String,
        github_family: bool,
    },
    /// Blocks a specific repository path (`["django", "django"]` or `["group", "sub", "repo"]`).
    Repo {
        canonical: String,
        scope: ForgeScope,
        segments: Vec<String>,
    },
}

/// Structured block decision returned when a request matches `blocked_repos`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitBlockDecision {
    pub matched_rule: String,
    pub reason: String,
}

/// Compiled per-sandbox `blocked_repos` enforcement policy.
#[derive(Debug, Clone, Default)]
pub struct BlockedRepoPolicy {
    rules: Vec<BlockedRepoRule>,
    normalized_entries: Vec<String>,
}

impl BlockedRepoPolicy {
    /// Validate and compile a list of `blocked_repos` patterns (`"owner/repo"`,
    /// `"https://github.com/owner/repo.git"`, `"github.com/owner/repo"`, or custom host/repo).
    pub fn from_entries(entries: &[String]) -> ApiResult<Self> {
        let mut rules = Vec::with_capacity(entries.len());
        let mut normalized_entries = Vec::with_capacity(entries.len());

        for raw in entries {
            let rule = parse_blocked_repo_rule(raw)?;
            let canonical = match &rule {
                BlockedRepoRule::HostOnly { canonical, .. } => canonical.clone(),
                BlockedRepoRule::Repo { canonical, .. } => canonical.clone(),
            };
            if !normalized_entries.contains(&canonical) {
                normalized_entries.push(canonical);
            }
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }

        Ok(Self {
            rules,
            normalized_entries,
        })
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    #[inline]
    pub fn normalized_entries(&self) -> &[String] {
        &self.normalized_entries
    }

    /// Inspect an HTTP request (`host`, `path`, optional `query`) against `blocked_repos`.
    pub fn check_http_request(
        &self,
        host: Option<&str>,
        path: &str,
        query: Option<&str>,
    ) -> Option<GitBlockDecision> {
        if self.rules.is_empty() {
            return None;
        }

        let norm_host = host.map(normalize_host).filter(|h| !h.is_empty());
        let decoded_path = percent_decode_str(path);
        let norm_segments = normalize_url_segments(&decoded_path);
        let decoded_query = query.map(|q| percent_decode_str(q).to_ascii_lowercase());

        for rule in &self.rules {
            match rule {
                BlockedRepoRule::HostOnly {
                    canonical,
                    host: rule_host,
                    github_family,
                } => {
                    if let Some(ref req_host) = norm_host {
                        if host_matches_rule(req_host, rule_host, *github_family) {
                            return Some(GitBlockDecision {
                                matched_rule: canonical.clone(),
                                reason: format!(
                                    "access to blocked repository host '{req_host}' denied by L7 policy '{canonical}'"
                                ),
                            });
                        }
                    }
                    if let Some(first_seg) = norm_segments.first() {
                        if host_matches_rule(first_seg, rule_host, *github_family) {
                            return Some(GitBlockDecision {
                                matched_rule: canonical.clone(),
                                reason: format!(
                                    "access to blocked repository host '{first_seg}' denied by L7 policy '{canonical}'"
                                ),
                            });
                        }
                    }
                }
                BlockedRepoRule::Repo {
                    canonical,
                    scope,
                    segments: target_segs,
                } => {
                    if !scope_allows_matching(scope, norm_host.as_deref(), &norm_segments) {
                        continue;
                    }
                    if path_matches_repo(&norm_segments, target_segs, scope) {
                        return Some(GitBlockDecision {
                            matched_rule: canonical.clone(),
                            reason: format!(
                                "access to blocked repository '{canonical}' denied by L7 anti-contamination policy"
                            ),
                        });
                    }
                    if let Some(ref q_lower) = decoded_query {
                        let repo_slash = target_segs.join("/");
                        if query_references_blocked_repo(&norm_segments, q_lower, &repo_slash) {
                            return Some(GitBlockDecision {
                                matched_rule: canonical.clone(),
                                reason: format!(
                                    "search/query access to blocked repository '{canonical}' denied by L7 anti-contamination policy"
                                ),
                            });
                        }
                    }
                }
            }
        }

        None
    }

    /// Inspect an HTTPS `CONNECT` request target (`"github.com:443"` or `"github.com:443/owner/repo"`).
    pub fn check_connect_target(&self, raw_target: &str) -> Option<GitBlockDecision> {
        if self.rules.is_empty() {
            return None;
        }

        let trimmed = raw_target.trim();
        let without_scheme = strip_known_scheme(trimmed);

        // If the CONNECT target includes a path (`host:port/owner/repo`), check full path rules first.
        if let Some((host_port, rest_path)) = without_scheme.split_once('/') {
            let path_with_slash = format!("/{rest_path}");
            let (path_part, query_part) = match path_with_slash.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (path_with_slash.as_str(), None),
            };
            let h = normalize_host(host_port);
            if let Some(decision) = self.check_http_request(Some(&h), path_part, query_part) {
                return Some(decision);
            }
        }

        let host = normalize_host(without_scheme.split('/').next().unwrap_or(without_scheme));
        if host.is_empty() {
            return None;
        }

        self.check_opaque_tls_host(&host)
    }

    /// Check whether an opaque TLS tunnel (via `CONNECT host:port` or TLS `ClientHello` SNI)
    /// must be rejected because encrypted traffic to `host` could access a blocked repository.
    pub fn check_opaque_tls_host(&self, raw_host: &str) -> Option<GitBlockDecision> {
        if self.rules.is_empty() {
            return None;
        }
        let host = normalize_host(raw_host);
        if host.is_empty() {
            return None;
        }

        for rule in &self.rules {
            match rule {
                BlockedRepoRule::HostOnly {
                    canonical,
                    host: rule_host,
                    github_family,
                } => {
                    if host_matches_rule(&host, rule_host, *github_family) {
                        return Some(GitBlockDecision {
                            matched_rule: canonical.clone(),
                            reason: format!(
                                "HTTPS CONNECT tunnel to blocked host '{host}' denied by L7 policy '{canonical}'"
                            ),
                        });
                    }
                }
                BlockedRepoRule::Repo {
                    canonical, scope, ..
                } => {
                    let covers_host = match scope {
                        ForgeScope::AnyForge => is_public_forge_host(&host),
                        ForgeScope::GitHub => is_github_family_host(&host),
                        ForgeScope::CustomHost(ch) => host_matches_rule(&host, ch, false),
                    };
                    if covers_host {
                        return Some(GitBlockDecision {
                            matched_rule: canonical.clone(),
                            reason: format!(
                                "HTTPS CONNECT tunnel to forge host '{host}' denied while blocked_repos rule '{canonical}' is active (opaque TLS bypasses repository path inspection)"
                            ),
                        });
                    }
                }
            }
        }

        None
    }
}
