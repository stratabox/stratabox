//! Allowlist entry parsing (IPv4 & IPv6 + IPv4-mapped IPv6 canonicalization) and `resolv.conf` helpers.

use super::registry::resolve_hostname_ipv4_bounded;
use super::{
    ipv4_prefix_mask, ipv6_prefix_mask, is_plausible_hostname, EndpointRule, IpProto,
    DNS_LOOKUP_TIMEOUT,
};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use stratabox_proto::error::{ApiError, ApiResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParsedCidr {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

/// Parse a flexible `custom_allowlist` entry into expanded IPv4 or IPv6 [`EndpointRule`]s.
pub fn parse_allowlist_entries(raw: &str) -> ApiResult<Vec<EndpointRule>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument("empty network allowlist entry"));
    }

    let (proto, default_port, rest) = if let Some(r) = trimmed.strip_prefix("tcp://") {
        (IpProto::Tcp, None, r)
    } else if let Some(r) = trimmed.strip_prefix("udp://") {
        (IpProto::Udp, None, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (IpProto::Tcp, Some(80u16), r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (IpProto::Tcp, Some(443u16), r)
    } else {
        (IpProto::Any, None, trimmed)
    };

    if rest.contains("://") {
        return Err(ApiError::invalid_argument(format!(
            "invalid nested scheme in allowlist entry '{raw}'"
        )));
    }

    if let Some(after_open) = rest.strip_prefix('[') {
        let Some((inside_brackets, after_close)) = after_open.split_once(']') else {
            return Err(ApiError::invalid_argument(format!(
                "unclosed '[' in IPv6 allowlist entry '{raw}'"
            )));
        };
        let mut explicit_port = None;
        let mut cidr_candidate = inside_brackets.to_string();
        if let Some(port_and_path) = after_close.strip_prefix(':') {
            let port_tok = port_and_path.split('/').next().unwrap_or("");
            let p = port_tok.parse::<u16>().map_err(|_| {
                ApiError::invalid_argument(format!("invalid port in allowlist entry '{raw}'"))
            })?;
            explicit_port = Some(p);
        } else if let Some(slash_rest) = after_close.strip_prefix('/') {
            let maybe_prefix = slash_rest.split('/').next().unwrap_or("");
            if !inside_brackets.contains('/') && maybe_prefix.parse::<u8>().is_ok() {
                cidr_candidate = format!("{inside_brackets}/{maybe_prefix}");
            }
        } else if !after_close.is_empty() {
            return Err(ApiError::invalid_argument(format!(
                "unexpected trailing tokens in IPv6 allowlist entry '{raw}'"
            )));
        }

        let port = explicit_port.or(default_port);
        let effective_proto = match (proto, port) {
            (IpProto::Any, Some(_)) => IpProto::Tcp,
            (other, _) => other,
        };
        let cidr = validate_and_normalize_ip_cidr(&cidr_candidate)?;
        return Ok(vec![EndpointRule {
            cidr,
            port,
            proto: effective_proto,
        }]);
    }

    if rest.matches(':').count() >= 2 {
        let addr_part = if let Some((hp, suffix)) = rest.split_once('/') {
            if suffix.parse::<u8>().is_ok() {
                rest
            } else {
                hp
            }
        } else {
            rest
        };
        let port = default_port;
        let effective_proto = match (proto, port) {
            (IpProto::Any, Some(_)) => IpProto::Tcp,
            (other, _) => other,
        };
        let cidr = validate_and_normalize_ip_cidr(addr_part)?;
        return Ok(vec![EndpointRule {
            cidr,
            port,
            proto: effective_proto,
        }]);
    }

    let host_port = if let Some((hp, suffix)) = rest.split_once('/') {
        let mask_part = suffix.split(':').next().unwrap_or("");
        if mask_part.parse::<u8>().is_ok() && !hp.contains(':') && !is_plausible_hostname(hp) {
            rest
        } else {
            hp
        }
    } else {
        rest
    };

    let (addr_part, explicit_port) = if let Some((lhs, rhs)) = host_port.rsplit_once(':') {
        if !lhs.contains(':') {
            let p = rhs.parse::<u16>().map_err(|_| {
                ApiError::invalid_argument(format!("invalid port in allowlist entry '{raw}'"))
            })?;
            (lhs, Some(p))
        } else {
            (host_port, None)
        }
    } else {
        (host_port, None)
    };

    let port = explicit_port.or(default_port);
    let effective_proto = match (proto, port) {
        (IpProto::Any, Some(_)) => IpProto::Tcp,
        (other, _) => other,
    };

    if is_plausible_hostname(addr_part) {
        let lookup_port = port.unwrap_or(443);
        let v4s = resolve_hostname_ipv4_bounded(addr_part, lookup_port, DNS_LOOKUP_TIMEOUT);
        if v4s.is_empty() {
            return Err(ApiError::invalid_argument(format!(
                "unable to resolve IPv4 address for allowlist hostname '{addr_part}'"
            )));
        }
        return Ok(v4s
            .into_iter()
            .map(|ip| EndpointRule {
                cidr: ip.to_string(),
                port,
                proto: effective_proto,
            })
            .collect());
    }

    let cidr = validate_and_normalize_ip_cidr(addr_part)?;
    Ok(vec![EndpointRule {
        cidr,
        port,
        proto: effective_proto,
    }])
}

/// Parse a single `custom_allowlist` entry (returning the primary normalized [`EndpointRule`]).
pub fn parse_allowlist_entry(raw: &str) -> ApiResult<EndpointRule> {
    parse_allowlist_entries(raw)?
        .into_iter()
        .next()
        .ok_or_else(|| {
            ApiError::invalid_argument(format!("empty allowlist resolution for '{raw}'"))
        })
}

/// Canonicalize IPv4-mapped IPv6 (`::ffff:a.b.c.d` /96..128) into `ParsedCidr::V4`.
pub(crate) fn parse_ip_cidr_parts(s: &str) -> ApiResult<ParsedCidr> {
    if let Some((ip_str, prefix_str)) = s.split_once('/') {
        let ip: IpAddr = ip_str.parse().map_err(|_| {
            ApiError::invalid_argument(format!("invalid IP address '{ip_str}' in CIDR '{s}'"))
        })?;
        let prefix: u8 = prefix_str.parse().map_err(|_| {
            ApiError::invalid_argument(format!("invalid CIDR prefix '{prefix_str}' in '{s}'"))
        })?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(ApiError::invalid_argument(format!(
                        "IPv4 CIDR prefix {prefix} > 32 in '{s}'"
                    )));
                }
                let mask = ipv4_prefix_mask(prefix);
                let net_ip = Ipv4Addr::from(u32::from(v4) & mask);
                Ok(ParsedCidr::V4(net_ip, prefix))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(ApiError::invalid_argument(format!(
                        "IPv6 CIDR prefix {prefix} > 128 in '{s}'"
                    )));
                }
                if prefix >= 96 {
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        let v4_pfx = prefix - 96;
                        let mask = ipv4_prefix_mask(v4_pfx);
                        let net_v4 = Ipv4Addr::from(u32::from(v4) & mask);
                        return Ok(ParsedCidr::V4(net_v4, v4_pfx));
                    }
                }
                let mask = ipv6_prefix_mask(prefix);
                let net_v6 = Ipv6Addr::from(u128::from(v6) & mask);
                Ok(ParsedCidr::V6(net_v6, prefix))
            }
        }
    } else {
        let ip: IpAddr = s.parse().map_err(|_| {
            ApiError::invalid_argument(format!("invalid IP address '{s}' in allowlist"))
        })?;
        match ip {
            IpAddr::V4(v4) => Ok(ParsedCidr::V4(v4, 32)),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Ok(ParsedCidr::V4(v4, 32))
                } else {
                    Ok(ParsedCidr::V6(v6, 128))
                }
            }
        }
    }
}

pub(in crate::network::policy) fn format_normalized_cidr(parsed: ParsedCidr) -> String {
    match parsed {
        ParsedCidr::V4(net_ip, 32) => net_ip.to_string(),
        ParsedCidr::V4(net_ip, prefix) => format!("{net_ip}/{prefix}"),
        ParsedCidr::V6(net_ip, 128) => net_ip.to_string(),
        ParsedCidr::V6(net_ip, prefix) => format!("{net_ip}/{prefix}"),
    }
}

fn validate_and_normalize_ip_cidr(s: &str) -> ApiResult<String> {
    let parsed = parse_ip_cidr_parts(s)?;
    Ok(format_normalized_cidr(parsed))
}

fn parse_non_loopback_ipv4_resolv_conf(path: &str) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = trimmed.strip_prefix("nameserver") else {
            continue;
        };
        let Some(tok) = rest.split_whitespace().next() else {
            continue;
        };
        if let Ok(ip) = tok.parse::<Ipv4Addr>() {
            if !ip.is_loopback() && !ip.is_unspecified() {
                let s = ip.to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
    out
}

/// Resolve effective upstream IPv4 DNS servers for a sandbox.
pub fn resolve_default_dns_servers(requested: &[String]) -> Vec<String> {
    let mut explicit = Vec::new();
    for raw in requested {
        let trimmed = raw.trim();
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            if !ip.is_unspecified() {
                let s = ip.to_string();
                if !explicit.contains(&s) {
                    explicit.push(s);
                }
            }
        }
    }
    if !explicit.is_empty() {
        return explicit;
    }

    for candidate in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        let found = parse_non_loopback_ipv4_resolv_conf(candidate);
        if !found.is_empty() {
            return found;
        }
    }

    vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
}

/// Render a `/etc/resolv.conf` payload for `dns_servers`.
pub fn render_resolv_conf(dns_servers: &[String]) -> String {
    let effective = if dns_servers.is_empty() {
        resolve_default_dns_servers(&[])
    } else {
        dns_servers.to_vec()
    };
    let mut out = String::new();
    for ns in effective {
        out.push_str("nameserver ");
        out.push_str(&ns);
        out.push('\n');
    }
    out
}
