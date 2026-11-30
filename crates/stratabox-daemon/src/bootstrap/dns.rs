//! Host DNS resolver discovery and `resolv.conf` parsing for bootstrapped sandbox rootfses.

use std::fs;
use std::net::IpAddr;

/// Parse non-loopback, non-unspecified IPv4 `nameserver` entries from a `resolv.conf` body,
/// preserving order while removing duplicates.
pub fn parse_non_loopback_dns_from_resolv_conf(contents: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        if keyword != "nameserver" {
            continue;
        }
        let Some(addr_str) = parts.next() else {
            continue;
        };
        if let Ok(IpAddr::V4(v4)) = addr_str.parse::<IpAddr>() {
            if !v4.is_loopback() && !v4.is_unspecified() {
                let s = v4.to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
    out
}

/// Detect real non-loopback upstream DNS servers from host configuration:
/// `/run/systemd/resolve/resolv.conf` -> `/etc/resolv.conf` -> `["1.1.1.1", "8.8.8.8"]`.
pub fn detect_upstream_dns_servers() -> Vec<String> {
    for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Ok(contents) = fs::read_to_string(path) {
            let parsed = parse_non_loopback_dns_from_resolv_conf(&contents);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
}

pub(crate) fn format_resolv_conf(servers: &[String]) -> String {
    let mut buf = String::new();
    for ns in servers {
        buf.push_str("nameserver ");
        buf.push_str(ns);
        buf.push('\n');
    }
    buf
}
