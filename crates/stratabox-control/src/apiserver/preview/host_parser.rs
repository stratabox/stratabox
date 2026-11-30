//! Stateless `O(1)` wildcard subdomain `Host` header parser (`<port>-<sandbox_id>.<domain>`).

use axum::extract::Request;
use axum::http::header;
use stratabox_proto::id::SandboxId;

/// Parsed `(port, sandbox_id)` extracted in `O(1)` from a Preview URL `Host` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewTarget {
    pub port: u16,
    pub sandbox_id: SandboxId,
}

/// Stateless `O(1)` parser matching `<port>-<sandbox_id>.<domain>` against an HTTP `Host` value.
///
/// - Strips optional `:listen_port` and trailing DNS dot.
/// - When `preview_base_domain` is `Some(dom)`, requires case-insensitive `.{dom}` suffix.
/// - When `preview_base_domain` is `None`, accepts any non-empty domain suffix (e.g.
///   `.sandbox.localhost`, `.sandbox.yourdomain.com`).
pub fn parse_preview_host(
    raw_host: &str,
    preview_base_domain: Option<&str>,
) -> Option<PreviewTarget> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') {
        return None;
    }
    let host_only = trimmed
        .split_once(':')
        .map_or(trimmed, |(h, _)| h)
        .trim()
        .trim_end_matches('.');
    if host_only.is_empty() {
        return None;
    }

    if let Some(base_raw) = preview_base_domain {
        let base = base_raw.trim().trim_start_matches('.').trim_end_matches('.');
        if base.is_empty() || host_only.len() <= base.len() + 1 {
            return None;
        }
        let split_at = host_only.len() - base.len();
        if host_only.as_bytes()[split_at - 1] != b'.' {
            return None;
        }
        if !host_only[split_at..].eq_ignore_ascii_case(base) {
            return None;
        }
        let label = &host_only[..split_at - 1];
        return parse_port_and_sandbox_label(label);
    }

    let (first_label, domain_rest) = host_only.split_once('.')?;
    if domain_rest.is_empty() {
        return None;
    }
    if let Some(target) = parse_port_and_sandbox_label(first_label) {
        return Some(target);
    }

    // Support `edge_id`s containing dots (e.g. `8000-stratabox-gpu.node_9-uvm-99ff00.sandbox.localhost`).
    if first_label.contains("-stratabox-") {
        for (idx, b) in host_only.bytes().enumerate() {
            if b == b'.' && idx + 1 < host_only.len() {
                if let Some(target) = parse_port_and_sandbox_label(&host_only[..idx]) {
                    return Some(target);
                }
            }
        }
    }

    None
}

fn parse_port_and_sandbox_label(label: &str) -> Option<PreviewTarget> {
    let (port_str, raw_sandbox_id) = label.split_once('-')?;
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    let sandbox_id = SandboxId::parse(raw_sandbox_id).ok()?;
    Some(PreviewTarget { port, sandbox_id })
}

pub(super) fn extract_request_host(req: &Request) -> Option<&str> {
    if let Some(hv) = req.headers().get(header::HOST) {
        if let Ok(s) = hv.to_str() {
            if !s.trim().is_empty() {
                return Some(s);
            }
        }
    }
    req.uri().authority().map(|a| a.as_str())
}
