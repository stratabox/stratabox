//! Per-sandbox L7 Time-Machine policy, capability token generation, session artifact caches,
//! and cloud IMDS SSRF host classification.

use crate::time_machine::cutoff::KnowledgeCutoff;
use crate::time_machine::git_guard::{normalize_host, BlockedRepoPolicy};
use crate::time_machine::npm::NpmFilterOutcome;
use crate::time_machine::pypi::PypiFilterOutcome;
use dashmap::DashMap;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use stratabox_proto::{now_epoch_ms, ApiResult, SandboxId};
use uuid::Uuid;

/// Configuration for the node-local L7 Time-Machine Gateway.
#[derive(Debug, Clone)]
pub struct TimeMachineGatewayConfig {
    pub bind_addr: SocketAddr,
    pub advertise_host: Option<String>,
    pub edge_listen_port: u16,
    pub pypi_upstream_url: String,
    pub npm_upstream_url: String,
    pub upstream_overrides: BTreeMap<String, String>,
}

/// Validated per-sandbox L7 Time-Machine policy.
#[derive(Debug, Clone)]
pub struct SandboxL7Policy {
    pub knowledge_cutoff: Option<KnowledgeCutoff>,
    pub blocked_repos: BlockedRepoPolicy,
}

impl SandboxL7Policy {
    /// Validate `knowledge_cutoff` and `blocked_repos`, returning `Ok(None)` when neither is active.
    pub fn from_request_fields(
        knowledge_cutoff: Option<&str>,
        blocked_repos: &[String],
    ) -> ApiResult<Option<Self>> {
        let parsed_cutoff = match knowledge_cutoff {
            Some(raw) => Some(KnowledgeCutoff::parse(raw)?),
            None => None,
        };
        let parsed_repos = BlockedRepoPolicy::from_entries(blocked_repos)?;
        if parsed_cutoff.is_none() && parsed_repos.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            knowledge_cutoff: parsed_cutoff,
            blocked_repos: parsed_repos,
        }))
    }
}

/// Environment variables and firewall allowlist endpoint generated when registering a sandbox.
#[derive(Debug, Clone)]
pub struct RegisteredL7SandboxEnv {
    pub token: String,
    pub gateway_host_port: String,
    pub env_overrides: BTreeMap<String, String>,
}

/// Snapshot of L7 Time-Machine Prometheus telemetry counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeMachineMetricsSnapshot {
    pub filtered_packages_total: u64,
    pub blocked_repo_requests_total: u64,
    pub active_sessions: u64,
}

pub(super) struct SandboxL7Session {
    #[allow(dead_code)]
    pub(super) sandbox_id: SandboxId,
    pub(super) token: String,
    pub(super) policy: SandboxL7Policy,
    pub(super) approved_artifacts: DashMap<String, String>,
    pub(super) approved_filenames: DashMap<String, ()>,
    pub(super) rejected_filenames: DashMap<String, ()>,
}

impl SandboxL7Session {
    pub(super) fn record_pypi_outcome(&self, outcome: &PypiFilterOutcome) {
        match outcome {
            PypiFilterOutcome::Allowed {
                approved_artifacts,
                approved_filenames,
                rejected_filenames,
                ..
            } => {
                for (k, v) in approved_artifacts {
                    self.approved_artifacts.insert(k.clone(), v.clone());
                }
                for f in approved_filenames {
                    self.approved_filenames.insert(f.clone(), ());
                }
                for f in rejected_filenames {
                    self.rejected_filenames.insert(f.clone(), ());
                }
            }
            PypiFilterOutcome::AllFilteredOut {
                rejected_filenames, ..
            } => {
                for f in rejected_filenames {
                    self.rejected_filenames.insert(f.clone(), ());
                }
            }
        }
    }

    pub(super) fn record_npm_outcome(&self, outcome: &NpmFilterOutcome) {
        match outcome {
            NpmFilterOutcome::Allowed {
                approved_tarballs,
                approved_tarball_names,
                rejected_tarball_names,
                ..
            } => {
                for (k, v) in approved_tarballs {
                    self.approved_artifacts.insert(k.clone(), v.clone());
                }
                for f in approved_tarball_names {
                    self.approved_filenames.insert(f.clone(), ());
                }
                for f in rejected_tarball_names {
                    self.rejected_filenames.insert(f.clone(), ());
                }
            }
            NpmFilterOutcome::AllFilteredOut {
                rejected_tarball_names,
                ..
            } => {
                for f in rejected_tarball_names {
                    self.rejected_filenames.insert(f.clone(), ());
                }
            }
        }
    }
}

pub(super) fn generate_capability_token(sandbox_id: &SandboxId) -> String {
    let mut os_rand = [0u8; 32];
    unsafe {
        let _ = libc::getrandom(os_rand.as_mut_ptr().cast(), os_rand.len(), 0);
    }
    let mut hasher = Sha256::new();
    hasher.update(os_rand);
    hasher.update(Uuid::new_v4().as_bytes());
    hasher.update(Uuid::new_v4().as_bytes());
    hasher.update(sandbox_id.as_str().as_bytes());
    hasher.update(now_epoch_ms().to_le_bytes());
    hex::encode(hasher.finalize())
}

pub(super) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(super) fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut items = vec!["127.0.0.1".to_string(), "localhost".to_string()];
    if let Some(raw) = existing {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty()
                && !items
                    .iter()
                    .any(|existing_item| existing_item.eq_ignore_ascii_case(trimmed))
            {
                items.push(trimmed.to_string());
            }
        }
    }
    items.join(",")
}

pub(super) fn is_blocked_imds_host(raw_host: &str) -> bool {
    let clean = normalize_host(raw_host);
    if clean == "metadata.google.internal" || clean == "metadata" {
        return true;
    }
    if let Ok(v4) = clean.parse::<Ipv4Addr>() {
        let oct = v4.octets();
        return oct[0] == 169 && oct[1] == 254;
    }
    if let Ok(v6) = clean.parse::<Ipv6Addr>() {
        if let Some(mapped) = v6.to_ipv4_mapped() {
            let oct = mapped.octets();
            return oct[0] == 169 && oct[1] == 254;
        }
        let segs = v6.segments();
        let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
        let is_aws_imds = v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
        return is_link_local || is_aws_imds;
    }
    false
}
