//! Firewall rule types, SSRF/IMDS IPv4 & IPv6 CIDR predicates, [`ServiceEndpointRegistry`],
//! and [`CompiledFirewallPolicy`] compilation.

mod allowlist;
mod compile;
mod registry;

pub(crate) use self::allowlist::{parse_ip_cidr_parts, ParsedCidr};
pub use self::allowlist::{
    parse_allowlist_entries, parse_allowlist_entry, render_resolv_conf, resolve_default_dns_servers,
};
pub use self::compile::{
    compile_endpoint_rules, compile_endpoint_rules_with_dns, compile_firewall_policy,
    CompiledFirewallPolicy,
};
pub use self::registry::ServiceEndpointRegistry;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// L4 protocol selector for per-sandbox firewall rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpProto {
    Tcp,
    Udp,
    Any,
}

/// Concrete IP/CIDR + optional port rule compiled into eBPF maps and `nftables`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointRule {
    pub cidr: String,
    pub port: Option<u16>,
    pub proto: IpProto,
}

impl EndpointRule {
    pub fn tcp(cidr: impl Into<String>, port: u16) -> Self {
        Self {
            cidr: cidr.into(),
            port: Some(port),
            proto: IpProto::Tcp,
        }
    }

    pub fn udp(cidr: impl Into<String>, port: u16) -> Self {
        Self {
            cidr: cidr.into(),
            port: Some(port),
            proto: IpProto::Udp,
        }
    }

    pub fn any(cidr: impl Into<String>) -> Self {
        Self {
            cidr: cidr.into(),
            port: None,
            proto: IpProto::Any,
        }
    }
}

/// Domain-based service endpoint dynamically resolved via DNS (`ToSocketAddrs`) into IPv4 `/32`
/// [`EndpointRule`]s and merged with baseline CIDR ranges.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainEndpointSpec {
    pub domain: String,
    pub port: u16,
    pub proto: IpProto,
}

impl DomainEndpointSpec {
    pub fn tcp(domain: impl Into<String>, port: u16) -> Self {
        Self {
            domain: domain.into(),
            port,
            proto: IpProto::Tcp,
        }
    }

    pub fn udp(domain: impl Into<String>, port: u16) -> Self {
        Self {
            domain: domain.into(),
            port,
            proto: IpProto::Udp,
        }
    }
}

pub(super) const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_millis(1_500);

/// Host-side environment variable listing optional comma- or colon-separated private IPv4 CIDRs
/// explicitly permitted by the host operator.
pub const ALLOW_PRIVATE_EGRESS_CIDRS_ENV: &str = "STRATABOX_ALLOW_PRIVATE_EGRESS_CIDRS";

/// Protected IPv4 CIDRs unconditionally blocked by default with higher priority than allowlist rules.
pub const PROTECTED_DENY_CIDRS_V4: &[&str] = &[
    "169.254.0.0/16",
    "10.233.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
];

/// Protected IPv6 CIDRs unconditionally blocked by default with higher priority than allowlist rules.
pub const PROTECTED_DENY_CIDRS_V6: &[&str] = &[
    "fe80::/10",
    "fc00::/7",
    "ff00::/8",
    "::ffff:0:0/96",
    "::/96",
    "64:ff9b::/96",
];

pub(crate) const PROTECTED_DENY_NETS_V4: [(Ipv4Addr, u8); 6] = [
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(10, 233, 0, 0), 16),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
];

pub(crate) const PROTECTED_DENY_NETS_V6: [(Ipv6Addr, u8); 6] = [
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    (Ipv6Addr::UNSPECIFIED, 96),
    (Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
];

pub(super) const AWS_IMDS_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

#[inline]
pub(crate) fn ipv4_prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    }
}

#[inline]
pub(crate) fn ipv6_prefix_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0u128
    } else if prefix >= 128 {
        !0u128
    } else {
        !0u128 << (128 - prefix)
    }
}

#[inline]
pub(crate) fn cidr_contains_ip(net: Ipv4Addr, prefix: u8, ip: Ipv4Addr) -> bool {
    let mask = ipv4_prefix_mask(prefix);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

#[inline]
pub(crate) fn cidr_v6_contains_ip(net: Ipv6Addr, prefix: u8, ip: Ipv6Addr) -> bool {
    let mask = ipv6_prefix_mask(prefix);
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

#[inline]
pub(super) fn cidr_is_subset_of(
    sub_net: Ipv4Addr,
    sub_prefix: u8,
    sup_net: Ipv4Addr,
    sup_prefix: u8,
) -> bool {
    if sub_prefix < sup_prefix {
        return false;
    }
    cidr_contains_ip(sup_net, sup_prefix, sub_net)
}

#[inline]
pub(super) fn cidr_v6_is_subset_of(
    sub_net: Ipv6Addr,
    sub_prefix: u8,
    sup_net: Ipv6Addr,
    sup_prefix: u8,
) -> bool {
    if sub_prefix < sup_prefix {
        return false;
    }
    cidr_v6_contains_ip(sup_net, sup_prefix, sub_net)
}

#[inline]
pub(super) fn cidrs_overlap(net_a: Ipv4Addr, pfx_a: u8, net_b: Ipv4Addr, pfx_b: u8) -> bool {
    let min_pfx = pfx_a.min(pfx_b);
    let mask = ipv4_prefix_mask(min_pfx);
    (u32::from(net_a) & mask) == (u32::from(net_b) & mask)
}

#[inline]
pub(super) fn cidrs_v6_overlap(net_a: Ipv6Addr, pfx_a: u8, net_b: Ipv6Addr, pfx_b: u8) -> bool {
    let min_pfx = pfx_a.min(pfx_b);
    let mask = ipv6_prefix_mask(min_pfx);
    (u128::from(net_a) & mask) == (u128::from(net_b) & mask)
}

#[inline]
pub fn is_imds_link_local_ipv4(ip: Ipv4Addr) -> bool {
    cidr_contains_ip(Ipv4Addr::new(169, 254, 0, 0), 16, ip)
}

#[inline]
pub fn is_imds_or_link_local_ipv6(ip: Ipv6Addr) -> bool {
    if ip == AWS_IMDS_IPV6
        || cidr_v6_contains_ip(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10, ip)
    {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_imds_link_local_ipv4(v4);
    }
    false
}

#[inline]
pub fn is_sibling_sandbox_ipv4(ip: Ipv4Addr) -> bool {
    cidr_contains_ip(Ipv4Addr::new(10, 233, 0, 0), 16, ip)
}

#[inline]
pub fn is_protected_ipv4(ip: Ipv4Addr) -> bool {
    PROTECTED_DENY_NETS_V4
        .iter()
        .any(|&(net, pfx)| cidr_contains_ip(net, pfx, ip))
}

#[inline]
pub fn is_protected_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() {
        return false;
    }
    PROTECTED_DENY_NETS_V6
        .iter()
        .any(|&(net, pfx)| cidr_v6_contains_ip(net, pfx, ip))
}

#[inline]
pub fn is_protected_cidr(net: Ipv4Addr, prefix: u8) -> bool {
    PROTECTED_DENY_NETS_V4
        .iter()
        .any(|&(p_net, p_pfx)| cidr_is_subset_of(net, prefix, p_net, p_pfx))
}

#[inline]
pub fn is_protected_cidr_v6(net: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 128 && net.is_loopback() {
        return false;
    }
    PROTECTED_DENY_NETS_V6
        .iter()
        .any(|&(p_net, p_pfx)| cidr_v6_is_subset_of(net, prefix, p_net, p_pfx))
}

#[inline]
pub(crate) fn is_imds_cidr(net: Ipv4Addr, prefix: u8) -> bool {
    cidr_is_subset_of(net, prefix, Ipv4Addr::new(169, 254, 0, 0), 16)
}

#[inline]
pub(crate) fn is_imds_cidr_v6(net: Ipv6Addr, prefix: u8) -> bool {
    cidr_v6_is_subset_of(net, prefix, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10)
        || cidrs_v6_overlap(net, prefix, AWS_IMDS_IPV6, 128)
        || cidrs_v6_overlap(
            net,
            prefix,
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0),
            112,
        )
}

pub(super) fn is_plausible_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.contains('/') || s.contains(':') {
        return false;
    }
    let has_alpha = s.bytes().any(|b| b.is_ascii_alphabetic());
    let valid_chars = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    has_alpha && valid_chars
}
