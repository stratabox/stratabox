//! Priority-tiered [`CompiledFirewallPolicy`] compilation and endpoint evaluation.

use super::allowlist::{
    format_normalized_cidr, parse_allowlist_entries, parse_ip_cidr_parts, ParsedCidr,
};
use super::{
    cidr_contains_ip, cidr_v6_contains_ip, is_imds_cidr, is_imds_cidr_v6, is_imds_link_local_ipv4,
    is_imds_or_link_local_ipv6, is_protected_cidr, is_protected_cidr_v6, is_protected_ipv4,
    is_protected_ipv6, is_sibling_sandbox_ipv4, EndpointRule, IpProto, ServiceEndpointRegistry,
    PROTECTED_DENY_CIDRS_V4,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use stratabox_proto::error::ApiResult;

/// Priority-tiered compiled firewall policy shared across `compile_endpoint_rules_with_dns`,
/// `CgroupEbpfFirewall`, and VM TAP `nftables`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFirewallPolicy {
    pub dns_rules: BTreeSet<EndpointRule>,
    pub host_private_allow_rules: BTreeSet<EndpointRule>,
    pub deny_cidrs: Vec<&'static str>,
    pub allow_rules: BTreeSet<EndpointRule>,
}

fn rule_matches_endpoint_v4(rule: &EndpointRule, ip: Ipv4Addr, port: u16, proto: IpProto) -> bool {
    let Ok(ParsedCidr::V4(net_ip, prefix)) = parse_ip_cidr_parts(&rule.cidr) else {
        return false;
    };
    if !cidr_contains_ip(net_ip, prefix, ip) {
        return false;
    }
    let proto_ok = rule.proto == IpProto::Any || proto == IpProto::Any || rule.proto == proto;
    let port_ok = rule.port.is_none() || rule.port == Some(port);
    proto_ok && port_ok
}

fn rule_matches_endpoint_v6(rule: &EndpointRule, ip: Ipv6Addr, port: u16, proto: IpProto) -> bool {
    let Ok(ParsedCidr::V6(net_ip, prefix)) = parse_ip_cidr_parts(&rule.cidr) else {
        return false;
    };
    if !cidr_v6_contains_ip(net_ip, prefix, ip) {
        return false;
    }
    let proto_ok = rule.proto == IpProto::Any || proto == IpProto::Any || rule.proto == proto;
    let port_ok = rule.port.is_none() || rule.port == Some(port);
    proto_ok && port_ok
}

impl CompiledFirewallPolicy {
    pub fn all_allow_rules(&self) -> BTreeSet<EndpointRule> {
        let mut out = BTreeSet::new();
        out.extend(self.dns_rules.iter().cloned());
        out.extend(self.host_private_allow_rules.iter().cloned());
        out.extend(self.allow_rules.iter().cloned());
        out
    }

    pub fn is_endpoint_allowed(&self, ip: Ipv4Addr, port: u16, proto: IpProto) -> bool {
        if ip.is_loopback() {
            return true;
        }
        if is_imds_link_local_ipv4(ip) {
            return false;
        }
        if self
            .dns_rules
            .iter()
            .any(|r| rule_matches_endpoint_v4(r, ip, port, proto))
        {
            return true;
        }
        if self
            .host_private_allow_rules
            .iter()
            .any(|r| rule_matches_endpoint_v4(r, ip, port, proto))
        {
            return true;
        }
        if is_protected_ipv4(ip) {
            return false;
        }
        self.allow_rules
            .iter()
            .any(|r| rule_matches_endpoint_v4(r, ip, port, proto))
    }

    pub fn is_endpoint_allowed_v6(&self, ip: Ipv6Addr, port: u16, proto: IpProto) -> bool {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return self.is_endpoint_allowed(v4, port, proto);
        }
        if ip.is_loopback() {
            return true;
        }
        if is_imds_or_link_local_ipv6(ip) {
            return false;
        }
        if self
            .dns_rules
            .iter()
            .any(|r| rule_matches_endpoint_v6(r, ip, port, proto))
        {
            return true;
        }
        if self
            .host_private_allow_rules
            .iter()
            .any(|r| rule_matches_endpoint_v6(r, ip, port, proto))
        {
            return true;
        }
        if is_protected_ipv6(ip) {
            return false;
        }
        self.allow_rules
            .iter()
            .any(|r| rule_matches_endpoint_v6(r, ip, port, proto))
    }
}

fn classify_untrusted_endpoint(
    ep: EndpointRule,
    registry: &ServiceEndpointRegistry,
    host_private_allow_rules: &mut BTreeSet<EndpointRule>,
    allow_rules: &mut BTreeSet<EndpointRule>,
) -> ApiResult<()> {
    let parsed = parse_ip_cidr_parts(&ep.cidr)?;
    let normalized = EndpointRule {
        cidr: format_normalized_cidr(parsed),
        port: ep.port,
        proto: ep.proto,
    };

    match parsed {
        ParsedCidr::V4(net_ip, prefix) => {
            if is_imds_cidr(net_ip, prefix) {
                tracing::warn!(
                    cidr = %normalized.cidr,
                    "dropping disallowed cloud IMDS / link-local endpoint from tenant allowlist"
                );
                return Ok(());
            }
            if is_protected_cidr(net_ip, prefix) {
                if registry.is_private_cidr_allowed(net_ip, prefix) {
                    host_private_allow_rules.insert(normalized);
                } else {
                    tracing::warn!(
                        cidr = %normalized.cidr,
                        "dropping disallowed private/sibling-sandbox endpoint from tenant allowlist (default SSRF deny)"
                    );
                }
            } else {
                allow_rules.insert(normalized);
            }
        }
        ParsedCidr::V6(net_ip, prefix) => {
            if is_imds_cidr_v6(net_ip, prefix) {
                tracing::warn!(
                    cidr = %normalized.cidr,
                    "dropping disallowed cloud IPv6 IMDS / link-local endpoint from tenant allowlist"
                );
                return Ok(());
            }
            if is_protected_cidr_v6(net_ip, prefix) {
                if registry.is_private_cidr_v6_allowed(net_ip, prefix) {
                    host_private_allow_rules.insert(normalized);
                } else {
                    tracing::warn!(
                        cidr = %normalized.cidr,
                        "dropping disallowed private IPv6 endpoint from tenant allowlist (default SSRF deny)"
                    );
                }
            } else {
                allow_rules.insert(normalized);
            }
        }
    }
    Ok(())
}

/// Compile enabled `network_rules`, `custom_allowlist`, and upstream `dns_servers` into a
/// priority-tiered [`CompiledFirewallPolicy`].
pub fn compile_firewall_policy(
    rules: &BTreeMap<String, bool>,
    custom_allowlist: &[String],
    registry: &ServiceEndpointRegistry,
    dns_servers: &[String],
) -> ApiResult<CompiledFirewallPolicy> {
    let mut host_private_allow_rules = BTreeSet::new();
    let mut allow_rules = BTreeSet::new();

    for (service, &enabled) in rules {
        if !enabled {
            continue;
        }
        if let Some((baseline_rules, dynamic_rules)) = registry.get_service_parts(service) {
            for ep in baseline_rules {
                let parsed = parse_ip_cidr_parts(&ep.cidr)?;
                let normalized = EndpointRule {
                    cidr: format_normalized_cidr(parsed),
                    port: ep.port,
                    proto: ep.proto,
                };
                match parsed {
                    ParsedCidr::V4(net_ip, prefix) => {
                        if is_imds_cidr(net_ip, prefix) {
                            tracing::warn!(
                                service = %service,
                                cidr = %ep.cidr,
                                "ignoring cloud IMDS baseline rule in service registry"
                            );
                            continue;
                        }
                        if is_protected_cidr(net_ip, prefix) {
                            host_private_allow_rules.insert(normalized);
                        } else {
                            allow_rules.insert(normalized);
                        }
                    }
                    ParsedCidr::V6(net_ip, prefix) => {
                        if is_imds_cidr_v6(net_ip, prefix) {
                            tracing::warn!(
                                service = %service,
                                cidr = %ep.cidr,
                                "ignoring cloud IPv6 IMDS baseline rule in service registry"
                            );
                            continue;
                        }
                        if is_protected_cidr_v6(net_ip, prefix) {
                            host_private_allow_rules.insert(normalized);
                        } else {
                            allow_rules.insert(normalized);
                        }
                    }
                }
            }
            for ep in dynamic_rules {
                classify_untrusted_endpoint(
                    ep,
                    registry,
                    &mut host_private_allow_rules,
                    &mut allow_rules,
                )?;
            }
        } else if service.contains('.') || service.contains('/') || service.contains(':') {
            for ep in parse_allowlist_entries(service)? {
                classify_untrusted_endpoint(
                    ep,
                    registry,
                    &mut host_private_allow_rules,
                    &mut allow_rules,
                )?;
            }
        }
    }

    for item in custom_allowlist {
        for ep in parse_allowlist_entries(item)? {
            classify_untrusted_endpoint(
                ep,
                registry,
                &mut host_private_allow_rules,
                &mut allow_rules,
            )?;
        }
    }

    let mut dns_rules = BTreeSet::new();
    let has_egress = !allow_rules.is_empty() || !host_private_allow_rules.is_empty();
    if has_egress {
        for raw_ns in dns_servers {
            let trimmed = raw_ns.trim();
            if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
                if !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !is_imds_link_local_ipv4(ip)
                    && !is_sibling_sandbox_ipv4(ip)
                {
                    let ip_str = ip.to_string();
                    dns_rules.insert(EndpointRule::udp(ip_str.clone(), 53));
                    dns_rules.insert(EndpointRule::tcp(ip_str, 53));
                }
            } else if let Ok(ip6) = trimmed.parse::<Ipv6Addr>() {
                if !ip6.is_loopback()
                    && !ip6.is_unspecified()
                    && ip6.to_ipv4_mapped().is_none()
                    && !is_imds_or_link_local_ipv6(ip6)
                {
                    let ip_str = ip6.to_string();
                    dns_rules.insert(EndpointRule::udp(ip_str.clone(), 53));
                    dns_rules.insert(EndpointRule::tcp(ip_str, 53));
                }
            }
        }
    }

    Ok(CompiledFirewallPolicy {
        dns_rules,
        host_private_allow_rules,
        deny_cidrs: PROTECTED_DENY_CIDRS_V4.to_vec(),
        allow_rules,
    })
}

/// Compile enabled `network_rules` and `custom_allowlist` into permitted [`EndpointRule`]s.
pub fn compile_endpoint_rules(
    rules: &BTreeMap<String, bool>,
    custom_allowlist: &[String],
    registry: &ServiceEndpointRegistry,
) -> ApiResult<BTreeSet<EndpointRule>> {
    Ok(compile_firewall_policy(rules, custom_allowlist, registry, &[])?.all_allow_rules())
}

/// Compile enabled `network_rules` and `custom_allowlist`, permitting UDP+TCP `:53` to
/// `dns_servers` strictly when egress is non-empty.
pub fn compile_endpoint_rules_with_dns(
    rules: &BTreeMap<String, bool>,
    custom_allowlist: &[String],
    registry: &ServiceEndpointRegistry,
    dns_servers: &[String],
) -> ApiResult<BTreeSet<EndpointRule>> {
    Ok(compile_firewall_policy(rules, custom_allowlist, registry, dns_servers)?.all_allow_rules())
}
